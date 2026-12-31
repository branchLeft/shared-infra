"""The ops1 look covers demo1's drain token, as it covers appt1's.

The mail collector makes one drain token per host in `mail_collector_drain_token_hosts`
(`mail_collector` role). `drain-token-hash` must cover every one of them, or no read-only look can
show whether the collector holds a token for demo1. The check prints only the SHA-256 of the token.
"""

from __future__ import annotations

import unittest

import host_look as look

DEMO1_TOKEN_FILE = "/etc/branchleft/mail-collector/drain-tokens/demo1"


class Demo1DrainTokenLookTest(unittest.TestCase):
    def test_demo1_token_file_is_in_the_drain_token_look(self) -> None:
        self.assertEqual(look.DRAIN_TOKEN_FILES["demo1"], DEMO1_TOKEN_FILE)


if __name__ == "__main__":
    unittest.main()
