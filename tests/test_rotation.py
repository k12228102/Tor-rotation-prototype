"""Offline tests for rotation-window scheduling."""

from __future__ import annotations

import unittest

from tor_rotation.rotation import rotation_window, validate_rotation_parameters


class RotationWindowTests(unittest.TestCase):
    def test_middle_of_epoch_activates_only_current(self) -> None:
        window = rotation_window(150.0, 100, 10, 20)
        self.assertEqual(window.current_epoch, 1)
        self.assertEqual(window.desired_epochs, frozenset({1}))

    def test_start_of_epoch_keeps_previous_during_overlap(self) -> None:
        window = rotation_window(205.0, 100, 10, 20)
        self.assertEqual(window.current_epoch, 2)
        self.assertEqual(window.desired_epochs, frozenset({1, 2}))

    def test_end_of_epoch_prepares_next(self) -> None:
        window = rotation_window(285.0, 100, 10, 20)
        self.assertEqual(window.current_epoch, 2)
        self.assertEqual(window.desired_epochs, frozenset({2, 3}))

    def test_exact_boundary_uses_new_current_and_previous(self) -> None:
        window = rotation_window(300.0, 100, 10, 20)
        self.assertEqual(window.current_epoch, 3)
        self.assertEqual(window.desired_epochs, frozenset({2, 3}))

    def test_origin_offsets_epoch_calculation(self) -> None:
        window = rotation_window(1_150.0, 100, 10, 20, origin_unix=1_000)
        self.assertEqual(window.current_epoch, 1)

    def test_overlapping_windows_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            validate_rotation_parameters(100, 50, 50)


if __name__ == "__main__":
    unittest.main()
