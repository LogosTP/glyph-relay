# SPDX-License-Identifier: Elastic-2.0
"""HeldSessionStore: SQLite persistence for held sessions (spec §6.1)."""
import os
import tempfile
import unittest

from glyph_relay.held import HeldSessionStore


class TestHeldStore(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "held.db")
        self.store = HeldSessionStore(self.path)

    def _target(self):
        return {"host": "mud.example.org", "port": 4000, "tls": True}

    def test_put_and_all_round_trip(self):
        self.store.put("sk1", "tenant-a", self._target(), b"blob-1", 100.0)
        rows = self.store.all()
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(r["session_key"], "sk1")
        self.assertEqual(r["tenant_id"], "tenant-a")
        self.assertEqual(r["target"], self._target())
        self.assertEqual(r["creds_blob"], b"blob-1")
        self.assertEqual(r["created_at"], 100.0)

    def test_put_is_upsert(self):
        self.store.put("sk1", "t", self._target(), b"v1", 1.0)
        self.store.put("sk1", "t", self._target(), b"v2", 2.0)
        rows = self.store.all()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["creds_blob"], b"v2")

    def test_delete(self):
        self.store.put("sk1", "t", self._target(), b"v", 1.0)
        self.assertTrue(self.store.delete("sk1"))
        self.assertEqual(self.store.all(), [])
        self.assertFalse(self.store.delete("sk1"))

    def test_delete_tenant(self):
        self.store.put("sk1", "t1", self._target(), b"v", 1.0)
        self.store.put("sk2", "t1", self._target(), b"v", 1.0)
        self.store.put("sk3", "t2", self._target(), b"v", 1.0)
        self.assertEqual(self.store.delete_tenant("t1"), 2)
        self.assertEqual({r["session_key"] for r in self.store.all()}, {"sk3"})

    def test_null_target_round_trips(self):
        self.store.put("sk1", "t", None, b"v", 1.0)
        self.assertIsNone(self.store.all()[0]["target"])

    def test_reopen_persists(self):
        self.store.put("sk1", "t", self._target(), b"v", 1.0)
        again = HeldSessionStore(self.path)
        self.assertEqual(len(again.all()), 1)


if __name__ == "__main__":
    unittest.main()
