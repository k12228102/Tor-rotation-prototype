"""Offline tests for Tor ED25519-V3 KeyBlob handling."""

import base64
import unittest

from nacl.bindings import crypto_core_ed25519_scalar_reduce

from tor_rotation import (
    decode_ed25519_v3_keyblob,
    derive_tor_epoch_key,
    encode_ed25519_v3_keyblob,
    onion_address_from_public_key,
    public_key_from_scalar,
)


class KeyBlobTests(unittest.TestCase):
    def setUp(self) -> None:
        self.private_scalar = crypto_core_ed25519_scalar_reduce(b"K" * 64)
        self.prf_secret = b"P" * 32

    def test_keyblob_round_trip(self) -> None:
        keyblob = encode_ed25519_v3_keyblob(
            self.private_scalar,
            self.prf_secret,
        )
        decoded = decode_ed25519_v3_keyblob(keyblob)
        self.assertEqual(decoded.private_scalar, self.private_scalar)
        self.assertEqual(decoded.prf_secret, self.prf_secret)

    def test_keyblob_decodes_to_64_bytes(self) -> None:
        keyblob = encode_ed25519_v3_keyblob(
            self.private_scalar,
            self.prf_secret,
        )
        self.assertEqual(len(base64.b64decode(keyblob)), 64)

    def test_keyblob_public_key_matches_scalar(self) -> None:
        keyblob = encode_ed25519_v3_keyblob(
            self.private_scalar,
            self.prf_secret,
        )
        decoded = decode_ed25519_v3_keyblob(keyblob)
        self.assertEqual(
            decoded.public_key,
            public_key_from_scalar(self.private_scalar),
        )

    def test_keyblob_onion_matches_public_key(self) -> None:
        keyblob = encode_ed25519_v3_keyblob(
            self.private_scalar,
            self.prf_secret,
        )
        decoded = decode_ed25519_v3_keyblob(keyblob)
        self.assertEqual(
            decoded.onion_address,
            onion_address_from_public_key(decoded.public_key),
        )

    def test_derived_tor_key_is_deterministic(self) -> None:
        client_secret = b"C" * 32
        master_prf_secret = b"R" * 32
        first = derive_tor_epoch_key(
            self.private_scalar,
            client_secret,
            master_prf_secret,
            epoch=12345,
        )
        second = derive_tor_epoch_key(
            self.private_scalar,
            client_secret,
            master_prf_secret,
            epoch=12345,
        )
        self.assertEqual(first.keyblob, second.keyblob)
        self.assertEqual(first.service_id, second.service_id)

    def test_prf_secret_changes_between_epochs(self) -> None:
        client_secret = b"C" * 32
        master_prf_secret = b"R" * 32
        first = derive_tor_epoch_key(
            self.private_scalar,
            client_secret,
            master_prf_secret,
            epoch=1,
        )
        second = derive_tor_epoch_key(
            self.private_scalar,
            client_secret,
            master_prf_secret,
            epoch=2,
        )
        self.assertNotEqual(first.prf_secret, second.prf_secret)

    def test_invalid_keyblob_length_is_rejected(self) -> None:
        too_short = base64.b64encode(b"X" * 63).decode("ascii")
        with self.assertRaises(ValueError):
            decode_ed25519_v3_keyblob(too_short)


if __name__ == "__main__":
    unittest.main()
