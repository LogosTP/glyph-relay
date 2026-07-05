# SPDX-License-Identifier: Elastic-2.0
"""Held sessions survive idle reaping but not revocation (spec §6.1)."""
import unittest

import glyph_relay.hub as hub_mod
import glyph_relay.sessions as sessions_mod
from glyph_relay.sessions import SessionManager


class _FakeUserSession:
    def __init__(self, *, host, port, email, password, character, use_tls,
                 ca_file=None, ca_data=None, connect_host=None, history=None,
                 tenant_id=None, session_key=None, push_notifier=None, held=False):
        self.host = host
        self.port = port
        self.tenant_id = tenant_id
        self.session_key = session_key
        self.held = held
        self.created_at = None
        self.last_active = 0.0     # ancient -> always past idle_ttl
        self.closed = False
        self.hub = hub_mod.Hub()

    async def start(self):
        pass

    def submit(self, text):
        return "ok"

    async def close(self):
        self.closed = True


class TestHeldReaping(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._orig = sessions_mod.UserSession
        sessions_mod.UserSession = _FakeUserSession

    def tearDown(self):
        sessions_mod.UserSession = self._orig

    def _mgr(self):
        return SessionManager(host="h", port=1, idle_ttl=60)

    async def test_non_held_is_reaped(self):
        mgr = self._mgr()
        await mgr.create_user_session("e", "p", "c", hold=False)
        await mgr.reap_idle(now=10_000.0)
        self.assertEqual(mgr.count_user_sessions(), 0)

    async def test_held_is_not_reaped(self):
        mgr = self._mgr()
        await mgr.create_user_session("e", "p", "c", hold=True)
        await mgr.reap_idle(now=10_000.0)
        self.assertEqual(mgr.count_user_sessions(), 1)


if __name__ == "__main__":
    unittest.main()
