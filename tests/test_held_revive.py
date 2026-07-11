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

    async def test_revive_rebuilds_characterless_session(self):
        # glyph-client#210: a blob sealed with character: null revives with
        # character None (no login character step is rebuilt).
        blob = credbox.seal(json.dumps(
            {"email": "e", "character": None, "password": "p"}).encode(), self.KEY)
        self.store.put("sk-nochar", "t1",
                       {"host": "mud.example.org", "port": 4000, "tls": True},
                       blob, 1.0)
        mgr = SessionManager(host="h", port=1, held_store=self.store, creds_key=self.KEY)
        n = await mgr.revive_held(resolver=lambda host: "8.8.8.8")
        self.assertEqual(n, 1)
        self.assertIsNone(mgr._sessions["sk-nochar"].character)

    async def test_revive_normalizes_pre_upgrade_empty_character(self):
        # Pre-#6 relays accepted character '' at POST /session and sealed it
        # verbatim into the held blob. Reviving such a blob must normalize
        # '' -> None exactly like a fresh characterless mint, so GET /sessions
        # never surfaces "character": "" for the same semantic input. Uses the
        # REAL UserSession (start() stubbed to skip I/O) because the choke
        # point under test is UserSession.__init__ itself.
        blob = credbox.seal(json.dumps(
            {"email": "e", "character": "", "password": "p"}).encode(), self.KEY)
        self.store.put("sk-emptychar", "t1",
                       {"host": "mud.example.org", "port": 4000, "tls": True},
                       blob, 1.0)
        async def _no_start(self):
            pass
        sessions_mod.UserSession = type(
            "_NoIOUserSession", (self._orig,), {"start": _no_start})
        mgr = SessionManager(host="h", port=1, held_store=self.store, creds_key=self.KEY)
        n = await mgr.revive_held(resolver=lambda host: "8.8.8.8")
        self.assertEqual(n, 1)
        self.assertIsNone(mgr._sessions["sk-emptychar"].character)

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

    async def test_revive_skips_row_that_raises_unexpectedly(self):
        # A row that blows up with something other than the explicit decode/allowlist
        # failures (e.g. a transient error starting the connection) must not abort the
        # whole revive, and -- unlike those explicit failures -- must NOT be dropped
        # from the store, since it may just need a retry on the next boot.
        blob = credbox.seal(json.dumps(
            {"email": "e", "character": "c", "password": "p"}).encode(), self.KEY)
        self.store.put("sk-boom", "boom",
                       {"host": "mud.example.org", "port": 4000, "tls": True}, blob, 1.0)
        self.store.put("sk-ok", "t1",
                       {"host": "mud.example.org", "port": 4000, "tls": True}, blob, 2.0)

        class _BoomUserSession(sessions_mod.UserSession):
            async def start(self):
                if self.tenant_id == "boom":
                    raise RuntimeError("boom")
                await super().start()

        sessions_mod.UserSession = _BoomUserSession
        mgr = SessionManager(host="h", port=1, held_store=self.store, creds_key=self.KEY)
        n = await mgr.revive_held(resolver=lambda host: "8.8.8.8")
        self.assertEqual(n, 1)
        self.assertEqual(mgr.count_user_sessions(), 1)
        self.assertIn("sk-ok", mgr._sessions)
        self.assertNotIn("sk-boom", mgr._sessions)
        keys = {r["session_key"] for r in self.store.all()}
        self.assertIn("sk-boom", keys)   # unexpected error -> row left for next attempt

    async def test_revive_signature_has_no_now_param(self):
        # `now` was dead: revive_held rebuilds sessions from each row's own persisted
        # created_at, never a caller-supplied clock. __main__.py calls revive_held()
        # with no arguments.
        import inspect
        params = inspect.signature(SessionManager.revive_held).parameters
        self.assertNotIn("now", params)


if __name__ == "__main__":
    unittest.main()
