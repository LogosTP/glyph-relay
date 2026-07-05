# tests/test_supervise_breaker.py
# SPDX-License-Identifier: Elastic-2.0
"""Integration coverage for the spec §6.1 circuit-breaker wiring inside
UserSession._supervise itself. test_loginbreaker.py only exercises the pure
LoginBreaker class in isolation -- nothing before this drove the real
connect-but-no-login cycle through ``_supervise`` and asserted it actually
trips the breaker and publishes ``login_paused`` to the hub."""
import unittest
from unittest import mock

import glyph_relay.sessions as sessions_module
from glyph_relay.loginbreaker import LoginBreaker
from glyph_relay.sessions import UserSession


class _EOFConnection:
    """A Connection double: ``connect()`` succeeds instantly; ``receive()`` is an
    async generator that ends immediately (EOF) without yielding a single
    ``(text, events)`` frame, so no login prompt is ever fed to ``LoginFlow`` and
    ``password_sent`` stays False; ``send()``/``close()`` are no-ops. Matches the
    real ``glyph_relay.connection.Connection`` construct/await contract used by
    ``_supervise``/``_run``/``_reader``/``_writer`` (constructor args are accepted
    and ignored -- ``_supervise`` passes host/port/use_tls/verify plus several
    keyword-only options)."""

    def __init__(self, *args, **kwargs):
        pass

    async def connect(self):
        return None

    async def receive(self):
        for _ in ():
            yield _   # pragma: no cover -- never reached; makes this a generator

    async def send(self, line):
        pass

    async def close(self):
        pass


class SuperviseBreakerTest(unittest.IsolatedAsyncioTestCase):
    async def test_repeated_connect_no_login_trips_breaker_and_publishes_paused(self):
        sess = UserSession(host="127.0.0.1", port=1, email="a@x.com",
                           password="pw-never-sent", character="Tester",
                           use_tls=False)
        # max_failures=1: the breaker trips on the very FIRST failed cycle, so
        # _supervise returns before it ever reaches the reconnect asyncio.sleep --
        # no sleep-patching needed, and the test completes fast.
        sess._breaker = LoginBreaker(max_failures=1)
        with mock.patch.object(sessions_module, "Connection", _EOFConnection):
            await sess.start()
            await sess._task
        self.assertTrue(sess._breaker.paused)
        statuses = [data["state"] for _id, kind, data in sess.hub.backlog()
                    if kind == "status"]
        self.assertIn("login_paused", statuses)
        # Confirm this really is the connect-then-EOF path (not some other
        # short-circuit): the session did connect and then disconnect before the
        # breaker tripped.
        self.assertIn("connected", statuses)
        self.assertIn("disconnected", statuses)

    async def test_no_secret_session_is_exempt_from_the_breaker(self):
        # spec §6.1: a no-login session (no password configured, so self._secrets
        # is empty) must NOT trip the breaker even after a connect-then-EOF cycle.
        sess = UserSession(host="127.0.0.1", port=1, email="a@x.com",
                           password=None, character=None, use_tls=False,
                           reconnect=False)
        self.assertEqual(sess._secrets, set())
        sess._breaker = LoginBreaker(max_failures=1)
        with mock.patch.object(sessions_module, "Connection", _EOFConnection):
            await sess.start()
            await sess._task
        self.assertFalse(sess._breaker.paused)
        statuses = [data["state"] for _id, kind, data in sess.hub.backlog()
                    if kind == "status"]
        self.assertNotIn("login_paused", statuses)


if __name__ == "__main__":
    unittest.main()
