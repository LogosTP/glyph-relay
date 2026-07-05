# SPDX-License-Identifier: Elastic-2.0
"""credbox: stdlib obfuscation for creds at rest (spec §6.2, posture B)."""
import unittest

from glyph_relay import credbox


class TestCredbox(unittest.TestCase):
    KEY = "unit-test-env-key"

    def test_round_trip(self):
        pt = b'{"email":"a@b.c","character":"Zed","password":"hunter2"}'
        blob = credbox.seal(pt, self.KEY)
        self.assertEqual(credbox.open(blob, self.KEY), pt)

    def test_blob_is_not_plaintext(self):
        pt = b"hunter2-secret-password"
        blob = credbox.seal(pt, self.KEY)
        self.assertNotIn(b"hunter2", blob)

    def test_wrong_key_returns_none(self):
        blob = credbox.seal(b"secret", self.KEY)
        self.assertIsNone(credbox.open(blob, "different-key"))

    def test_tamper_returns_none(self):
        blob = bytearray(credbox.seal(b"secret", self.KEY))
        blob[-1] ^= 0x01
        self.assertIsNone(credbox.open(bytes(blob), self.KEY))

    def test_malformed_returns_none(self):
        self.assertIsNone(credbox.open(b"", self.KEY))
        self.assertIsNone(credbox.open(b"not-an-envelope", self.KEY))

    def test_nonce_makes_ciphertexts_differ(self):
        pt = b"same-plaintext"
        self.assertNotEqual(credbox.seal(pt, self.KEY), credbox.seal(pt, self.KEY))


if __name__ == "__main__":
    unittest.main()
