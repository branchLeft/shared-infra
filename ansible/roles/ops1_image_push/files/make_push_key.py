"""Make ops1's request-signing key on the host: 32 random bytes, and the public half as hex.

An Ed25519 private key is its 32-byte seed. The public key is derived here by the reference
arithmetic of RFC 8032 (section 5.1.5), so no key leaves the host and nothing needs a library the
host lacks. The private file is created exclusively, mode 0600, and an existing key is refused,
never replaced. Usage: make_push_key.py PRIVATE_PATH PUBLIC_PATH
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sys
from typing import Final

P: Final = 2**255 - 19
D: Final = -121665 * pow(121666, P - 2, P) % P
Q: Final = 2**252 + 27742317777372353535851937790883648493
I_SQRT: Final = pow(2, (P - 1) // 4, P)
BASE_Y: Final = 4 * pow(5, P - 2, P) % P


class KeyRefusedError(Exception):
    """The key was not made. The reason is a fixed code that holds no text from any input."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _recover_x(y: int, sign: int) -> int:
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * I_SQRT % P
    if x % 2 != sign:
        x = P - x
    return x


BASE_X: Final = _recover_x(BASE_Y, 0)
BASE: Final = (BASE_X, BASE_Y, 1, BASE_X * BASE_Y % P)
IDENTITY: Final = (0, 1, 1, 0)


def _add(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    a1, a2, a3, a4 = a
    b1, b2, b3, b4 = b
    aa = (a2 - a1) * (b2 - b1) % P
    bb = (a2 + a1) * (b2 + b1) % P
    cc = 2 * a4 * b4 * D % P
    dd = 2 * a3 * b3 % P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def _encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, P - 2, P)
    x_affine, y_affine = x * z_inv % P, y * z_inv % P
    encoded = bytearray(y_affine.to_bytes(32, "little"))
    encoded[31] |= (x_affine & 1) << 7
    return bytes(encoded)


def public_key(seed: bytes) -> bytes:
    """The Ed25519 public key of a 32-byte seed (RFC 8032, section 5.1.5).

    Raises:
        KeyRefusedError: the seed is not 32 bytes.
    """
    if len(seed) != 32:
        raise KeyRefusedError("seed_length")
    digest = bytearray(hashlib.sha512(seed).digest()[:32])
    digest[0] &= 248
    digest[31] &= 127
    digest[31] |= 64
    scalar = int.from_bytes(bytes(digest), "little") % Q
    return _encode(_mul(scalar, BASE))


def make(private: os.PathLike[str] | str, public: os.PathLike[str] | str) -> None:
    """Create the private seed (exclusively, 0600) and write its public half as hex.

    A seed that exists without its public half (a run that stopped after the seed was written) is
    never replaced: its public half is derived from it again, so the key the host holds is the one
    the public half names.

    Raises:
        KeyRefusedError: both files already exist, or the seed is not 32 bytes.
    """
    if os.path.exists(private):
        if os.path.exists(public):
            raise KeyRefusedError("private_key_exists")
        with open(private, "rb") as source:
            seed = source.read()
        if len(seed) != 32:
            raise KeyRefusedError("seed_length")
        _write_public(public, seed)
        return
    seed = secrets.token_bytes(32)
    try:
        fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as error:
        raise KeyRefusedError("private_key_exists") from error
    with os.fdopen(fd, "wb") as sink:
        sink.write(seed)
    _write_public(public, seed)


def _write_public(public: os.PathLike[str] | str, seed: bytes) -> None:
    public_fd = os.open(public, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(public_fd, "w") as sink:
        sink.write(public_key(seed).hex() + "\n")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: make_push_key.py PRIVATE_PATH PUBLIC_PATH", file=sys.stderr)
        return 2
    try:
        make(argv[0], argv[1])
    except KeyRefusedError as error:
        print(f"refused: {error.reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
