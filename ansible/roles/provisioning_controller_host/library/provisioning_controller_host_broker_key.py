#!/usr/bin/python
"""Make the promotion controller's broker key on the host, once, root-only, and never again.

The controller signs its requests to the demo broker with an Ed25519 key it reads as 32 raw bytes
(promotionConfig.ts, brokerKeyFile). This module makes that file when it is absent: the seed is 32
random bytes from the operating system, written at mode 0400 in a way that a crash cannot leave
half a key at the final name. An existing key is never replaced; a key that has gone while its
public file remains is refused, because a new key would change what the broker trusts. The public
half is derived here in pure Python (RFC 8032 section 5.1.5), so the host needs no library, and it
is written to a world-readable file as one base64 line. The public half is not a secret.

The private bytes are read or made in this process only. A refusal is a fixed code and a path,
never a value, so the module can be shown.
"""

import base64
import hashlib
import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: provisioning_controller_host_broker_key
short_description: Make the promotion controller's broker key if it is absent
description:
  - Makes the 32-byte Ed25519 seed the promotion controller signs its broker requests with, at
    mode 0400, only when the file is absent. Writes the public half, base64, to a world-readable
    file. Never replaces an existing key. Refuses to make a new key while the public file exists
    and the key does not.
options:
  path:
    description: Absolute path of the raw seed file. Its directory must exist.
    type: str
    required: true
  public_file:
    description: Absolute path of the world-readable file the public half is written to.
    type: str
    required: true
author:
  - branchLeft
"""

EXAMPLES = r"""
- name: Make the promotion controller's broker key if absent
  provisioning_controller_host_broker_key:
    path: /etc/branchleft/provisioning-controller/broker-signing-key
    public_file: /etc/branchleft/provisioning-controller/broker-signing-key.pub
"""

RETURN = r"""
public_key:
  description: The public half as one base64 line. Not a secret.
  returned: success
  type: str
"""

E_KEY_FORM = "E-KEY-FORM"
E_KEY_LOST = "E-KEY-LOST"
E_NOT_ABSOLUTE = "E-NOT-ABSOLUTE"

# ---------------------------------------------------------------------------------------------
# Ed25519 public half from a seed, RFC 8032 section 5.1.5. Pure Python, no dependency.
# Not constant-time: it runs once, on the host, as root, with no one timing it.
# ---------------------------------------------------------------------------------------------
P = 2**255 - 19
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

Point = tuple[int, int, int, int]


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def _base_point() -> Point:
    g_y = 4 * pow(5, P - 2, P) % P
    g_x = _recover_x(g_y, 0)
    assert g_x is not None  # noqa: S101 - the base point's y is a fixed constant with an x
    return (g_x, g_y, 1, g_x * g_y % P)


BASE: Point = _base_point()


def _point_add(a: Point, b: Point) -> Point:
    t1 = (a[1] - a[0]) * (b[1] - b[0]) % P
    t2 = (a[1] + a[0]) * (b[1] + b[0]) % P
    t3 = 2 * a[3] * b[3] * D % P
    t4 = 2 * a[2] * b[2] % P
    e, f, g, h = t2 - t1, t4 - t3, t4 + t3, t2 + t1
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _point_mul(scalar: int, point: Point) -> Point:
    result: Point = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        scalar >>= 1
    return result


def _compress(point: Point) -> bytes:
    z_inv = pow(point[2], P - 2, P)
    x = point[0] * z_inv % P
    y = point[1] * z_inv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def derive_public(seed: bytes) -> bytes:
    """Return the 32-byte Ed25519 public half of a 32-byte seed."""
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _compress(_point_mul(scalar, BASE))


class RefusalError(Exception):
    """A stop with a fixed code and the path it concerns. It never holds a value."""

    def __init__(self, code: str, path: str) -> None:
        super().__init__(f"{code}: {path}")
        self.code = code
        self.path = path


@dataclass(frozen=True)
class Outcome:
    changed: bool
    public_key: str


def _write_new(path: str, data: bytes, mode: int) -> None:
    """Write a file in one step: a temporary name in the same directory, then a rename."""
    temporary = f"{path}.tmp"
    if os.path.lexists(temporary):
        os.unlink(temporary)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(temporary, mode)
    os.rename(temporary, path)


def _read_key(path: str) -> bytes | None:
    """Return the seed bytes of an existing key file, or None when there is no file.

    Raises:
        RefusalError: E-KEY-FORM when the path is not a regular file of 32 bytes.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise RefusalError(E_KEY_FORM, path)
    with open(path, "rb") as handle:
        seed = handle.read()
    if len(seed) != 32:
        raise RefusalError(E_KEY_FORM, path)
    return seed


def ensure_key(path: str, public_file: str, check_mode: bool) -> Outcome:
    """Make the key if absent, mend its mode, and write the public half. Never replace a key.

    Raises:
        RefusalError: E-NOT-ABSOLUTE for a relative path; E-KEY-LOST when the key has gone
            while its public file remains; E-KEY-FORM for a key that is not 32 bytes.
    """
    for name in (path, public_file):
        if not os.path.isabs(name):
            raise RefusalError(E_NOT_ABSOLUTE, name)
    changed = False
    seed = _read_key(path)
    if seed is None:
        if os.path.lexists(public_file):
            raise RefusalError(E_KEY_LOST, path)
        seed = os.urandom(32)
        changed = True
        if not check_mode:
            _write_new(path, seed, 0o400)
    elif stat.S_IMODE(os.lstat(path).st_mode) != 0o400:
        changed = True
        if not check_mode:
            os.chmod(path, 0o400)
    public = base64.b64encode(derive_public(seed)).decode("ascii")
    wanted = public + "\n"
    current = None
    if os.path.lexists(public_file):
        with open(public_file, encoding="ascii") as handle:
            current = handle.read()
    if current != wanted:
        changed = True
        if not check_mode:
            _write_new(public_file, wanted.encode("ascii"), 0o444)
    return Outcome(changed=changed, public_key=public)


def main(argv: Sequence[str] | None = None) -> None:
    module = AnsibleModule(
        argument_spec={
            "path": {"type": "str", "required": True},
            "public_file": {"type": "str", "required": True},
        },
        supports_check_mode=True,
    )
    try:
        outcome = ensure_key(
            module.params["path"], module.params["public_file"], module.check_mode
        )
    except RefusalError as refused:
        module.fail_json(msg=f"{refused.code}: a path the module will not touch; {refused.path}")
    except OSError as error:
        module.fail_json(msg=f"E-IO: {type(error).__name__}")
    module.exit_json(changed=outcome.changed, public_key=outcome.public_key)


if __name__ == "__main__":
    main()
