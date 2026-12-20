#!/usr/bin/python3 -I
"""The VERIFY_SCRIPT for ops1's listed-image push.

pushOciImage calls its verify script with three arguments: the image reference, the repository and
the signer workflow. The installed verifier (branchleft-verify-image, deploy_verifier role) needs
--bundle-from-oci to verify with no GitHub API credential, which ops1 does not hold. This adds that
flag and runs the verifier with no shell: a refusal, or the verifier's own exit status, is returned.
Usage: listed_image_verify.py REF REPO SIGNER
"""

from __future__ import annotations

import os
import sys
from typing import Final

VERIFIER: Final = "/usr/local/sbin/branchleft-verify-image"
BUNDLE_FLAG: Final = "--bundle-from-oci"


class WrongArgumentsError(ValueError):
    """The script was not given REF REPO SIGNER."""

    def __init__(self) -> None:
        super().__init__("expected REF REPO SIGNER")


def verifier_command(args: list[str]) -> list[str]:
    """The verifier's argv for REF REPO SIGNER (the first element of args is the script's own name).

    Raises:
        WrongArgumentsError: the number of arguments is not three.
    """
    if len(args) != 4:
        raise WrongArgumentsError()
    return [VERIFIER, args[1], args[2], args[3], BUNDLE_FLAG]


if __name__ == "__main__":
    command = verifier_command(sys.argv)
    os.execv(VERIFIER, command)  # noqa: S606 - argv from constants and the three arguments, no shell
