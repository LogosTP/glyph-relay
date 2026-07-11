# SPDX-License-Identifier: Elastic-2.0
"""Held sessions are persisted (sealed) on create and removed on teardown (§6.1/§6.2)."""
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
        self.host = host; self.port = port; self.use_tls = use_tls
        self.email = email; self.password = password; self.character = character
        self.tenant_id = tenant_id; self.session_key = session_key; self.held = held
        self.last_active = 0.0; self.closed = False; self.hub = hub_mod.Hub()

    async def start(self):
        pass

    def submit(self, text):
        return "ok"

    async def close(self):
        self.closed = True


class TestHeldPersist(unittest.IsolatedAsyncioTestCase):
    KEY = "env-key"

    def setUp(self):
        self._orig = sessions_mod.UserSession
        sessions_mod.UserSession = _FakeUserSession
        self.store = HeldSessionStore(os.path.join(tempfile.mkdtemp(), "held.db"))

    def tearDown(self):
        sessions_mod.UserSession = self._orig

    def _mgr(self, key=KEY):
        return SessionManager(host="h", port=1, idle_ttl=60,
                              held_store=self.store, creds_key=key)

    async def test_held_create_writes_sealed_row(self):
        mgr = self._mgr()
        tok = await mgr.create_user_session(
            "e@x", "pw-secret", "Zed", tenant_id="t1",
            target={"host": "m", "port": 4000, "tls": True}, hold=True)
        rows = self.store.all()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["session_key"], tok)
        self.assertNotIn(b"pw-secret", rows[0]["creds_blob"])
        creds = json.loads(credbox.open(rows[0]["creds_blob"], self.KEY))
        self.assertEqual(creds, {"email": "e@x", "character": "Zed", "password": "pw-secret"})

    async def test_held_create_seals_character_none_for_characterless_session(self):
        # glyph-client#210: a character-less mint must survive the persist path —
        # the sealed blob carries character: null, never a fabricated string.
        mgr = self._mgr()
        tok = await mgr.create_user_session(
            "e@x", "pw-secret", None, tenant_id="t1",
            target={"host": "m", "port": 4000, "tls": True}, hold=True)
        rows = self.store.all()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["session_key"], tok)
        creds = json.loads(credbox.open(rows[0]["creds_blob"], self.KEY))
        self.assertEqual(creds,
                         {"email": "e@x", "character": None, "password": "pw-secret"})

    async def test_non_held_writes_nothing(self):
        mgr = self._mgr()
        await mgr.create_user_session("e", "p", "c", hold=False)
        self.assertEqual(self.store.all(), [])

    async def test_no_creds_key_skips_persistence(self):
        mgr = self._mgr(key=None)
        await mgr.create_user_session("e", "p", "c", hold=True)
        self.assertEqual(self.store.all(), [])

    async def test_persist_opt_out_writes_nothing(self):
        # Spec §4 RAM-only hold tier (#4): held but persist=False -> no creds at rest,
        # even though the store + key are fully configured.
        mgr = self._mgr()
        await mgr.create_user_session("e", "p", "c", hold=True, persist=False)
        self.assertEqual(self.store.all(), [])

    async def test_persist_opt_out_still_reap_exempt(self):
        # The RAM-only tier keeps the app-close survival half of hold: the idle
        # reaper must still skip the session (only relay reboot loses it).
        mgr = self._mgr()
        tok = await mgr.create_user_session("e", "p", "c", hold=True, persist=False)
        await mgr.reap_idle(now=10_000.0)          # idle_ttl=60, last_active=0.0
        self.assertIsNotNone(mgr.session_for_token(tok))

    async def test_unregister_deletes_row(self):
        mgr = self._mgr()
        tok = await mgr.create_user_session("e", "p", "c", hold=True)
        await mgr.unregister(tok)
        self.assertEqual(self.store.all(), [])

    async def test_close_all_preserves_held_row(self):
        mgr = self._mgr()
        await mgr.create_user_session("e", "p", "c", hold=True)
        await mgr.close_all()
        self.assertEqual(len(self.store.all()), 1)   # survives shutdown → revivable

    async def test_reap_tenant_purges_orphaned_held_row(self):
        # A held row can outlive its live session (e.g. revive_held broke on the
        # global cap before reaching it) -- admin revoke must still purge it, or a
        # revoked tenant's held session comes back on the next reboot.
        mgr = self._mgr()
        self.store.put("orphan-sk", "t-gone", {"host": "m", "port": 4000, "tls": True},
                       b"blob", 1.0)
        n = await mgr.reap_tenant("t-gone")
        self.assertEqual(n, 0)                        # no LIVE session for this tenant
        self.assertEqual(self.store.all(), [])         # but the orphaned row is purged


if __name__ == "__main__":
    unittest.main()
