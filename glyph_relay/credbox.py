# SPDX-License-Identifier: Elastic-2.0
"""Modest at-rest obfuscation for stored MUD login creds (spec §6.2, posture B).

Stdlib-only (no crypto dependency): an encrypt-then-MAC envelope built from a
PBKDF2-derived key + an HMAC-SHA256 CTR keystream. This is NOT a substitute for
the operational encrypted-volume requirement (docs/privacy-hosted.md); it is a
second layer so a DB-file leak WITHOUT the env key does not reveal passwords.

Envelope: MAGIC(4) | salt(16) | nonce(12) | tag(32) | ciphertext. The key comes
from an env secret (RELAY_CREDS_KEY), never written to the DB. Each seal() uses a
fresh random salt+nonce, so identical plaintexts never collide.
"""
import hashlib
import hmac
import os
import struct

_MAGIC = b"GRC1"
_SALT = 16
_NONCE = 12
_TAG = 32
_ITERS = 200000
_DKLEN = 64


def _derive(env_key, salt):
    dk = hashlib.pbkdf2_hmac("sha256", env_key.encode("utf-8"), salt, _ITERS, dklen=_DKLEN)
    return dk[:32], dk[32:]


def _keystream(cipher_key, nonce, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(cipher_key, nonce + struct.pack(">I", counter),
                         hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def seal(plaintext, env_key):
    """Obfuscate ``plaintext`` (bytes) under ``env_key``; return an envelope (bytes)."""
    salt = os.urandom(_SALT)
    nonce = os.urandom(_NONCE)
    cipher_key, mac_key = _derive(env_key, salt)
    ks = _keystream(cipher_key, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, ks))
    tag = hmac.new(mac_key, _MAGIC + salt + nonce + ct, hashlib.sha256).digest()
    return _MAGIC + salt + nonce + tag + ct


def open(blob, env_key):    # noqa: A001 - deliberate module-level name
    """Reverse ``seal``. Return plaintext bytes, or ``None`` on any failure."""
    if not isinstance(blob, (bytes, bytearray)):
        return None
    blob = bytes(blob)
    head = 4 + _SALT + _NONCE + _TAG
    if len(blob) < head or blob[:4] != _MAGIC:
        return None
    off = 4
    salt = blob[off:off + _SALT]; off += _SALT
    nonce = blob[off:off + _NONCE]; off += _NONCE
    tag = blob[off:off + _TAG]; off += _TAG
    ct = blob[off:]
    cipher_key, mac_key = _derive(env_key, salt)
    expect = hmac.new(mac_key, _MAGIC + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expect, tag):
        return None
    ks = _keystream(cipher_key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, ks))
