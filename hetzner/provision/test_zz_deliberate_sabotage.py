"""Deliberately bad change, to record the four checks going red. Removed by the next commit."""

import unittest


class DeliberateSabotage(unittest.TestCase):
    def test_this_must_fail(self) -> None:
        self.fail("deliberate sabotage")
