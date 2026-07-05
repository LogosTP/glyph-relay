# SPDX-License-Identifier: Elastic-2.0
"""Held sessions are rebuilt from the store on boot (spec §6.1 revive-on-boot)."""
import json
import os
import tempfile
import unittest

import glyph_relay.hub as hub_mod
import glyph_relay.sessions as sessions_mod
from glyph_relay import credbox
from glyph_relay.held import HeldSessionStore
from glyph_relay.sessions import SessionManager


class _FakeUserSession:
    def __init__(self, *, host, port, email, password, character, use_tls,
                 ca_file=None, ca_data=None, connect_host=None, history=None,
                 tenant_id=None, session_key=None, push_notifier=None, held=False):
        self.host = host; self.port = port; self.email = email
        self.password = password; self.character = character
        self.connect_host = connect_host
        self.tenant_id = tenant_id; self.session_key = session_key; self.held = held
        self.last_active = 0.0; self.closed = False; self.hub = hub_mod.Hub()

    async def start(self):
        pass

    def submit(self, text):
        return "ok"

    async def close(self):
        self.closed = True


class TestHeldRevive(unittest.IsolatedAsyncioTestCase):
    KEY = "env-key"

    def setUp(self):
        self._orig = sessions_mod.UserSession
        sessions_mod.UserSession = _FakeUserSession
        self.store = HeldSessionStore(os.path.join(tempfile.mkdtemp(), "held.db"))

    def tearDown(self):
        sessions_mod.UserSession = self._orig

    def _seed(self):
        blob = credbox.seal(json.dumps(
            {"email": "e", "character": "c", "password": "p"}).encode(), self.KEY)
        self.store.put("sk1", "t1", {"host": "mud.example.org", "port": 4000, "tls": True},
                       blob, 1.0)

    async def test_revive_rebuilds_sessions(self):
        self._seed()
        mgr = SessionManager(host="h", port=1, held_store=self.store, creds_key=self.KEY)
        n = await mgr.revive_held(resolver=lambda host: "8.8.8.8")   # allowed public IP
        self.assertEqual(n, 1)
        self.assertEqual(mgr.count_user_sessions(), 1)
        sess = mgr._sessions["sk1"]                     # revived under its original key
        self.assertEqual(sess.host, "mud.example.org")  # target host used
        self.assertEqual(sess.connect_host, "8.8.8.8")  # pinned IP
        self.assertTrue(sess.held)

    async def test_revive_skips_disallowed_target(self):
        self._seed()
        mgr = SessionManager(host="h", port=1, held_store=self.store, creds_key=self.KEY)
        n = await mgr.revive_held(resolver=lambda host: "127.0.0.1")  # loopback → blocked
        self.assertEqual(n, 0)
        self.assertEqual(self.store.all(), [])          # dropped

    async def test_no_key_revives_nothing(self):
        self._seed()
        mgr = SessionManager(host="h", port=1, held_store=self.store, creds_key=None)
        self.assertEqual(await mgr.revive_held(resolver=lambda host: "8.8.8.8"), 0)


if __name__ == "__main__":
    unittest.main()
