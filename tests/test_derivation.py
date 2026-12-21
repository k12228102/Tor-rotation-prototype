"""Unit tests for the phase-2 mathematical prototype."""

import unittest

from nacl.bindings import crypto_core_ed25519_scalar_reduce

from tor_rotation import (
    derive_epoch_keypair,
    derive_public_key,
    derive_tweak,
    onion_address_from_public_key,
    public_key_from_scalar,
)


class DerivationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.master_private = crypto_core_ed25519_scalar_reduce(b"A" * 64)
        self.master_public = public_key_from_scalar(self.master_private)
        self.shared_secret = b"S" * 32

    def test_public_and_private_derivation_match(self) -> None:
        result = derive_epoch_keypair(
            self.master_private,
            self.shared_secret,
            epoch=12345,
        )
        self.assertEqual(
            public_key_from_scalar(result.private_scalar),
            result.public_key,
        )

    def test_client_can_derive_same_public_key(self) -> None:
        epoch = 12345
        result = derive_epoch_keypair(
            self.master_private,
            self.shared_secret,
            epoch,
        )
        tweak = derive_tweak(
            self.shared_secret,
            self.master_public,
            epoch,
        )
        client_public = derive_public_key(self.master_public, tweak)
        self.assertEqual(client_public, result.public_key)

    def test_different_epochs_produce_different_keys(self) -> None:
        first = derive_epoch_keypair(
            self.master_private,
            self.shared_secret,
            epoch=1,
        )
        second = derive_epoch_keypair(
            self.master_private,
            self.shared_secret,
            epoch=2,
        )
        self.assertNotEqual(first.public_key, second.public_key)

    def test_onion_address_has_v3_length(self) -> None:
        address = onion_address_from_public_key(self.master_public)
        self.assertTrue(address.endswith(".onion"))
        self.assertEqual(len(address.removesuffix(".onion")), 56)


if __name__ == "__main__":
    unittest.main()
