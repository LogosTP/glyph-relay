# SPDX-License-Identifier: Elastic-2.0
"""SQLite store of HELD sessions so the relay can revive them after a reboot
(spec §6.1). One row per live held session, keyed by session_key and tagged with
tenant_id (for admin revoke/purge teardown). ``creds_blob`` is the credbox-sealed
{email, character, password}; target is the per-session {host, port, tls, ca?}.

Encryption at rest is operational (encrypted volume, docs/privacy-hosted.md); the
sealed creds_blob (credbox) is the extra layer. Never store the plaintext password.
"""
import sqlite3
import time


def _connect(path):
    conn = sqlite3.connect(path, timeout=5.0)
    for _ in range(10):
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            break
        except sqlite3.OperationalError:
            time.sleep(0.05)
    return conn


class HeldSessionStore:
    """Durable index of held sessions (stdlib sqlite3)."""

    def __init__(self, path):
        self.path = path
        conn = _connect(path)
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS held_sessions ("
                "session_key TEXT PRIMARY KEY, tenant_id TEXT, "
                "target_host TEXT, target_port INTEGER, target_tls INTEGER, "
                "target_ca TEXT, creds_blob BLOB NOT NULL, created_at REAL NOT NULL)")
            conn.commit()
        finally:
            conn.close()

    def put(self, session_key, tenant_id, target, creds_blob, created_at):
        host = port = tls = ca = None
        if target is not None:
            host = target["host"]
            port = int(target["port"])
            tls = 1 if target["tls"] else 0
            ca = target.get("ca")
        conn = _connect(self.path)
        try:
            conn.execute(
                "INSERT INTO held_sessions (session_key, tenant_id, target_host, "
                "target_port, target_tls, target_ca, creds_blob, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(session_key) DO UPDATE SET tenant_id=excluded.tenant_id, "
                "target_host=excluded.target_host, target_port=excluded.target_port, "
                "target_tls=excluded.target_tls, target_ca=excluded.target_ca, "
                "creds_blob=excluded.creds_blob, created_at=excluded.created_at",
                (session_key, tenant_id, host, port, tls, ca,
                 sqlite3.Binary(creds_blob), created_at))
            conn.commit()
        finally:
            conn.close()

    def delete(self, session_key):
        conn = _connect(self.path)
        try:
            cur = conn.execute("DELETE FROM held_sessions WHERE session_key = ?",
                               (session_key,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def delete_tenant(self, tenant_id):
        conn = _connect(self.path)
        try:
            cur = conn.execute("DELETE FROM held_sessions WHERE tenant_id = ?",
                               (tenant_id,))
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()

    def all(self):
        conn = _connect(self.path)
        try:
            cur = conn.execute(
                "SELECT session_key, tenant_id, target_host, target_port, target_tls, "
                "target_ca, creds_blob, created_at FROM held_sessions ORDER BY created_at")
            rows = cur.fetchall()
        finally:
            conn.close()
        out = []
        for r in rows:
            target = None
            if r[2] is not None:
                target = {"host": r[2], "port": r[3], "tls": bool(r[4])}
                if r[5] is not None:
                    target["ca"] = r[5]
            out.append({"session_key": r[0], "tenant_id": r[1], "target": target,
                        "creds_blob": bytes(r[6]), "created_at": r[7]})
        return out
