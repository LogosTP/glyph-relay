# SPDX-License-Identifier: Elastic-2.0
"""LoginBreaker pauses auto-relogin after K consecutive login failures (spec §6.1)."""
import unittest

from glyph_relay.loginbreaker import LoginBreaker


class TestLoginBreaker(unittest.TestCase):
    def test_pauses_after_k_failures(self):
        b = LoginBreaker(max_failures=3)
        for _ in range(2):
            b.record(logged_in=False)
        self.assertFalse(b.paused)
        b.record(logged_in=False)
        self.assertTrue(b.paused)

    def test_success_resets(self):
        b = LoginBreaker(max_failures=3)
        b.record(logged_in=False)
        b.record(logged_in=False)
        b.record(logged_in=True)
        b.record(logged_in=False)
        self.assertFalse(b.paused)

    def test_stays_paused(self):
        b = LoginBreaker(max_failures=1)
        b.record(logged_in=False)
        self.assertTrue(b.paused)
        b.record(logged_in=False)
        self.assertTrue(b.paused)


if __name__ == "__main__":
    unittest.main()
