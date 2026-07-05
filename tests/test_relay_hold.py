# SPDX-License-Identifier: Elastic-2.0
"""POST /session honours the optional `hold` flag (spec §6.1)."""
import json
import unittest

from glyph_relay.relay import Relay


class _FakeManager:
    def __init__(self):
        self.calls = []

    def count_user_sessions(self, tenant_id=None):
        return 0

    async def create_user_session(self, email, password, character, *,
                                  tenant_id=None, target=None, connect_host=None,
                                  enrollment_id=None, hold=False, now=None):
        self.calls.append({"hold": hold, "target": target})
        return "tok-123"


class TestRelayHold(unittest.IsolatedAsyncioTestCase):
    async def _create(self, body):
        mgr = _FakeManager()
        srv = Relay(manager=mgr, token="boot")
        captured = {}

        async def _respond(writer, status, payload):
            captured["status"] = status
            captured["payload"] = payload
        srv._respond = _respond

        async def _read_body(reader, headers):
            return json.dumps(body).encode("utf-8")
        srv._read_body = _read_body
        await srv._serve_create_session(reader=None, writer=None, headers={})
        return mgr, captured

    async def test_hold_true_is_passed(self):
        mgr, cap = await self._create(
            {"email": "e", "password": "p", "character": "c", "hold": True})
        self.assertEqual(cap["status"], 200)
        self.assertTrue(mgr.calls[0]["hold"])

    async def test_hold_defaults_false(self):
        mgr, cap = await self._create(
            {"email": "e", "password": "p", "character": "c"})
        self.assertFalse(mgr.calls[0]["hold"])


if __name__ == "__main__":
    unittest.main()
