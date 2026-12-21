"""Tor ED25519-V3 private KeyBlob encoding and derivation helpers.

Tor's control protocol serializes an ED25519-V3 private key as 64 bytes:

    32-byte secret scalar || 32-byte PRF secret

The concatenation is Base64 encoded without embedded whitespace.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from dataclasses import dataclass

from .derive import (
    PUBLIC_KEY_SIZE,
    SCALAR_SIZE,
    DerivedKeyPair,
    derive_epoch_keypair,
    public_key_from_scalar,
)
from .onion import onion_address_from_public_key

PRF_SECRET_SIZE = 32
KEYBLOB_RAW_SIZE = SCALAR_SIZE + PRF_SECRET_SIZE
PRF_DOMAIN_SEPARATOR = b"rotating-onion-ed25519-prf-v1"


@dataclass(frozen=True)
class TorEd25519V3PrivateKey:
    """Decoded Tor ED25519-V3 private signing material."""

    private_scalar: bytes
    prf_secret: bytes

    @property
    def public_key(self) -> bytes:
        """Return the Ed25519 public key corresponding to the secret scalar."""

        return public_key_from_scalar(self.private_scalar)

    @property
    def onion_address(self) -> str:
        """Return the v3 onion address corresponding to the public key."""

        return onion_address_from_public_key(self.public_key)

    @property
    def service_id(self) -> str:
        """Return the onion service identifier without the .onion suffix."""

        return self.onion_address.removesuffix(".onion")

    def encode(self) -> str:
        """Serialize the key using Tor's ED25519-V3 KeyBlob format."""

        return encode_ed25519_v3_keyblob(self.private_scalar, self.prf_secret)


@dataclass(frozen=True)
class DerivedTorKey:
    """Derived epoch keypair plus Tor's server-only PRF secret."""

    keypair: DerivedKeyPair
    prf_secret: bytes
    keyblob: str

    @property
    def onion_address(self) -> str:
        return onion_address_from_public_key(self.keypair.public_key)

    @property
    def service_id(self) -> str:
        return self.onion_address.removesuffix(".onion")


def _require_bytes(value: bytes, expected: int, name: str) -> None:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
    if len(value) != expected:
        raise ValueError(f"{name} must contain exactly {expected} bytes")


def encode_ed25519_v3_keyblob(private_scalar: bytes, prf_secret: bytes) -> str:
    """Encode scalar and PRF secret as a Tor ED25519-V3 KeyBlob."""

    _require_bytes(private_scalar, SCALAR_SIZE, "private_scalar")
    _require_bytes(prf_secret, PRF_SECRET_SIZE, "prf_secret")

    if private_scalar == b"\x00" * SCALAR_SIZE:
        raise ValueError("private_scalar must not be zero")

    raw = private_scalar + prf_secret
    return base64.b64encode(raw).decode("ascii")


def decode_ed25519_v3_keyblob(keyblob: str) -> TorEd25519V3PrivateKey:
    """Decode and validate a Tor ED25519-V3 Base64 KeyBlob."""

    if not isinstance(keyblob, str):
        raise TypeError("keyblob must be a string")

    compact = "".join(keyblob.split())
    if not compact:
        raise ValueError("keyblob must not be empty")

    padded = compact + ("=" * (-len(compact) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("keyblob is not valid Base64") from exc

    if len(raw) != KEYBLOB_RAW_SIZE:
        raise ValueError(
            f"decoded keyblob must contain exactly {KEYBLOB_RAW_SIZE} bytes"
        )

    private_scalar = raw[:SCALAR_SIZE]
    prf_secret = raw[SCALAR_SIZE:]

    if private_scalar == b"\x00" * SCALAR_SIZE:
        raise ValueError("decoded private scalar is zero")

    return TorEd25519V3PrivateKey(private_scalar, prf_secret)


def derive_prf_secret(
    master_prf_secret: bytes,
    master_public_key: bytes,
    epoch: int,
    *,
    context: bytes = PRF_DOMAIN_SEPARATOR,
) -> bytes:
    """Derive an epoch-specific, server-only Ed25519 nonce PRF secret.

    This secret must not be derived from the client derivation secret. A client
    that knew the PRF secret could reconstruct deterministic signing nonces and
    could recover the signing scalar from an observed signature.
    """

    _require_bytes(master_prf_secret, PRF_SECRET_SIZE, "master_prf_secret")
    _require_bytes(master_public_key, PUBLIC_KEY_SIZE, "master_public_key")

    if not isinstance(epoch, int):
        raise TypeError("epoch must be an integer")
    if epoch < 0:
        raise ValueError("epoch must not be negative")
    if not isinstance(context, bytes) or not context:
        raise ValueError("context must be non-empty bytes")

    message = (
        context
        + len(master_public_key).to_bytes(2, "big")
        + master_public_key
        + epoch.to_bytes(8, "big")
    )
    return hmac.new(master_prf_secret, message, hashlib.sha512).digest()[:32]


def derive_tor_epoch_key(
    master_private_scalar: bytes,
    client_derivation_secret: bytes,
    master_prf_secret: bytes,
    epoch: int,
) -> DerivedTorKey:
    """Derive a complete Tor ED25519-V3 private key for one epoch."""

    keypair = derive_epoch_keypair(
        master_private_scalar,
        client_derivation_secret,
        epoch,
    )
    master_public_key = public_key_from_scalar(master_private_scalar)
    prf_secret = derive_prf_secret(
        master_prf_secret,
        master_public_key,
        epoch,
    )
    keyblob = encode_ed25519_v3_keyblob(keypair.private_scalar, prf_secret)

    decoded = decode_ed25519_v3_keyblob(keyblob)
    if not hmac.compare_digest(decoded.public_key, keypair.public_key):
        raise RuntimeError("encoded KeyBlob does not reproduce the derived public key")

    return DerivedTorKey(keypair, prf_secret, keyblob)
