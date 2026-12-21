"""Deterministic rotating Tor onion key prototype."""

from .derive import (
    DOMAIN_SEPARATOR,
    DerivedKeyPair,
    derive_epoch_keypair,
    derive_private_scalar,
    derive_public_key,
    derive_tweak,
    public_key_from_scalar,
)
from .onion import onion_address_from_public_key
from .tor_keyblob import (
    DerivedTorKey,
    TorEd25519V3PrivateKey,
    decode_ed25519_v3_keyblob,
    derive_prf_secret,
    derive_tor_epoch_key,
    encode_ed25519_v3_keyblob,
)

__all__ = [
    "DOMAIN_SEPARATOR",
    "DerivedKeyPair",
    "DerivedTorKey",
    "TorEd25519V3PrivateKey",
    "decode_ed25519_v3_keyblob",
    "derive_epoch_keypair",
    "derive_private_scalar",
    "derive_prf_secret",
    "derive_public_key",
    "derive_tor_epoch_key",
    "derive_tweak",
    "encode_ed25519_v3_keyblob",
    "onion_address_from_public_key",
    "public_key_from_scalar",
]

from .rotation import (
    RotationWindow,
    rotation_window,
    seconds_until_schedule_change,
    validate_rotation_parameters,
)

__all__ += [
    "RotationWindow",
    "rotation_window",
    "seconds_until_schedule_change",
    "validate_rotation_parameters",
]
