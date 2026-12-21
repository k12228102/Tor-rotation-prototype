"""Tor v3 onion-address encoding."""

from __future__ import annotations

import base64
import hashlib

PUBLIC_KEY_SIZE = 32
ONION_VERSION = b"\x03"
CHECKSUM_PREFIX = b".onion checksum"


def onion_address_from_public_key(public_key: bytes) -> str:
    """Encode a 32-byte Ed25519 public key as a Tor v3 onion address."""

    if not isinstance(public_key, bytes):
        raise TypeError("public_key must be bytes")
    if len(public_key) != PUBLIC_KEY_SIZE:
        raise ValueError("public_key must contain exactly 32 bytes")

    checksum = hashlib.sha3_256(
        CHECKSUM_PREFIX + public_key + ONION_VERSION
    ).digest()[:2]

    payload = public_key + checksum + ONION_VERSION
    encoded = base64.b32encode(payload).decode("ascii").lower()
    return f"{encoded}.onion"
