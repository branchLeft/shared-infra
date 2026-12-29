"""Checks of the runner slots of the Molecule shards."""

import math
import unittest

import molecule_slots


class SlotsTest(unittest.TestCase):
    def test_every_matrix_index_has_a_slot_below_the_cap(self) -> None:
        for run_number in (1, 2, 13, 14, 15, 9999):
            found = molecule_slots.slots(run_number)
            self.assertEqual(len(found), molecule_slots.MATRIX_LIMIT)
            self.assertEqual(set(found), set(range(molecule_slots.SLOTS)))

    def test_shards_of_one_run_do_not_share_a_slot_until_all_are_used(self) -> None:
        for run_number in range(1, 30):
            first = molecule_slots.slots(run_number)[: molecule_slots.SLOTS]
            self.assertEqual(len(set(first)), molecule_slots.SLOTS)

    def test_one_shard_runs_that_follow_each_other_use_every_slot(self) -> None:
        starts = {molecule_slots.slots(n)[0] for n in range(1, molecule_slots.SLOTS + 1)}
        self.assertEqual(len(starts), molecule_slots.SLOTS)
        self.assertEqual(math.gcd(5, molecule_slots.SLOTS), 1)

    def test_the_cap_leaves_runners_for_everything_else(self) -> None:
        self.assertLess(molecule_slots.SLOTS, 20)

    def test_a_run_number_that_is_not_positive_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            molecule_slots.slots(0)


if __name__ == "__main__":
    unittest.main()
