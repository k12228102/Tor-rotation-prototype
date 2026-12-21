"""Ed25519 scalar and public-key derivation primitives.

This module intentionally works with raw Ed25519 scalars rather than Ed25519
seeds. That distinction is essential: a standard Ed25519 seed is hashed and
clamped before it becomes the signing scalar.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from nacl.bindings import (
    crypto_core_ed25519_add,
    crypto_core_ed25519_scalar_add,
    crypto_core_ed25519_scalar_reduce,
    crypto_scalarmult_ed25519_base_noclamp,
)

SCALAR_SIZE = 32
PUBLIC_KEY_SIZE = 32
DOMAIN_SEPARATOR = b"rotating-onion-key-derivation-v1"


@dataclass(frozen=True)
class DerivedKeyPair:
    """A derived raw Ed25519 scalar and its corresponding public key."""

    private_scalar: bytes
    public_key: bytes
    tweak: bytes
    epoch: int


def _require_length(value: bytes, expected: int, name: str) -> None:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
    if len(value) != expected:
        raise ValueError(f"{name} must contain exactly {expected} bytes")


def _require_epoch(epoch: int) -> None:
    if not isinstance(epoch, int):
        raise TypeError("epoch must be an integer")
    if epoch < 0:
        raise ValueError("epoch must not be negative")


def derive_tweak(
    shared_secret: bytes,
    master_public_key: bytes,
    epoch: int,
    *,
    context: bytes = DOMAIN_SEPARATOR,
) -> bytes:
    """Derive a deterministic non-zero scalar for one epoch.

    HMAC-SHA-512 produces the 64 bytes required by
    crypto_core_ed25519_scalar_reduce(). The master public key and context bind
    the tweak to one service and one protocol version.
    """

    if not isinstance(shared_secret, bytes):
        raise TypeError("shared_secret must be bytes")
    if len(shared_secret) < 32:
        raise ValueError("shared_secret should contain at least 32 random bytes")

    _require_length(master_public_key, PUBLIC_KEY_SIZE, "master_public_key")
    _require_epoch(epoch)

    if not isinstance(context, bytes) or not context:
        raise ValueError("context must be non-empty bytes")

    message = (
        context
        + len(master_public_key).to_bytes(2, "big")
        + master_public_key
        + epoch.to_bytes(8, "big")
    )
    digest = hmac.new(shared_secret, message, hashlib.sha512).digest()
    tweak = crypto_core_ed25519_scalar_reduce(digest)

    if tweak == b"\x00" * SCALAR_SIZE:
        raise ValueError("derived tweak is zero; choose a different context or epoch")

    return tweak


def public_key_from_scalar(private_scalar: bytes) -> bytes:
    """Calculate P = sB from a raw Ed25519 scalar without clamping."""

    _require_length(private_scalar, SCALAR_SIZE, "private_scalar")
    return crypto_scalarmult_ed25519_base_noclamp(private_scalar)


def derive_private_scalar(master_private_scalar: bytes, tweak: bytes) -> bytes:
    """Calculate s_epoch = s_master + tweak modulo the Ed25519 group order."""

    _require_length(master_private_scalar, SCALAR_SIZE, "master_private_scalar")
    _require_length(tweak, SCALAR_SIZE, "tweak")

    derived = crypto_core_ed25519_scalar_add(master_private_scalar, tweak)
    if derived == b"\x00" * SCALAR_SIZE:
        raise ValueError("derived private scalar is zero")
    return derived


def derive_public_key(master_public_key: bytes, tweak: bytes) -> bytes:
    """Calculate P_epoch = P_master + tweak*B."""

    _require_length(master_public_key, PUBLIC_KEY_SIZE, "master_public_key")
    _require_length(tweak, SCALAR_SIZE, "tweak")

    tweak_public_key = crypto_scalarmult_ed25519_base_noclamp(tweak)
    return crypto_core_ed25519_add(master_public_key, tweak_public_key)


def derive_epoch_keypair(
    master_private_scalar: bytes,
    shared_secret: bytes,
    epoch: int,
    *,
    context: bytes = DOMAIN_SEPARATOR,
) -> DerivedKeyPair:
    """Derive both sides and verify that they correspond mathematically."""

    master_public_key = public_key_from_scalar(master_private_scalar)
    tweak = derive_tweak(
        shared_secret,
        master_public_key,
        epoch,
        context=context,
    )

    private_scalar = derive_private_scalar(master_private_scalar, tweak)
    public_from_private = public_key_from_scalar(private_scalar)
    public_from_public = derive_public_key(master_public_key, tweak)

    if not hmac.compare_digest(public_from_private, public_from_public):
        raise RuntimeError("private and public derivation produced different keys")

    return DerivedKeyPair(
        private_scalar=private_scalar,
        public_key=public_from_public,
        tweak=tweak,
        epoch=epoch,
    )
