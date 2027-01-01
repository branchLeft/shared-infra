#!/usr/bin/python3 -I
"""The VERIFY_SCRIPT for ops1's listed-image push.

pushOciImage calls its verify script with three arguments: the image reference, the repository and
the signer workflow. The installed verifier (branchleft-verify-image, deploy_verifier role) needs
--bundle-from-oci to verify with no GitHub API credential, which ops1 does not hold. This adds that
flag and runs the verifier with no shell: a refusal, or the verifier's own exit status, is returned.

The verifier runs `gh` by name, and deploy_verifier installs gh outside the default PATH, so this
puts gh's directory first and gives gh the verifier's own HOME. Without it every image is refused.
Usage: listed_image_verify.py REF REPO SIGNER
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from typing import Final

VERIFIER: Final = "/usr/local/sbin/branchleft-verify-image"
BUNDLE_FLAG: Final = "--bundle-from-oci"
# Copies of deploy_verifier's deploy_verifier_gh_dir and deploy_verifier_home (ANS-12: no role
# imports another). tests/unit/test_listed_image_verify.py holds them equal.
GH_DIR: Final = "/usr/local/libexec/branchleft-verifier"
VERIFIER_HOME: Final = "/var/lib/branchleft/verifier-home"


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


def verifier_environment(inherited: Mapping[str, str]) -> dict[str, str]:
    """The unit's environment (DOCKER_CONFIG among it), with gh findable and the verifier's HOME."""
    return {**inherited, "PATH": f"{GH_DIR}:/usr/bin:/bin", "HOME": VERIFIER_HOME}


if __name__ == "__main__":
    command = verifier_command(sys.argv)
    # argv is constants and the three arguments, and no shell is run.
    os.execve(VERIFIER, command, verifier_environment(os.environ))  # noqa: S606
