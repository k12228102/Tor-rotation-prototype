"""Demonstrate matching private-side and public-side key derivation."""

from __future__ import annotations

import argparse
import secrets
import time

from nacl.bindings import crypto_core_ed25519_scalar_reduce

from tor_rotation import (
    derive_epoch_keypair,
    derive_public_key,
    derive_tweak,
    onion_address_from_public_key,
    public_key_from_scalar,
)


def random_scalar() -> bytes:
    """Generate a uniformly reduced scalar from 64 random bytes."""

    while True:
        scalar = crypto_core_ed25519_scalar_reduce(secrets.token_bytes(64))
        if scalar != b"\x00" * 32:
            return scalar


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prototype deterministic rotating onion key derivation"
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=3600,
        help="Epoch duration in seconds (default: 3600)",
    )
    parser.add_argument(
        "--epoch",
        type=int,
        default=None,
        help="Explicit epoch number; otherwise derive it from the current time",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.interval <= 0:
        raise SystemExit("--interval must be greater than zero")

    epoch = args.epoch
    if epoch is None:
        epoch = int(time.time()) // args.interval

    master_private_scalar = random_scalar()
    master_public_key = public_key_from_scalar(master_private_scalar)
    shared_secret = secrets.token_bytes(32)

    server_result = derive_epoch_keypair(
        master_private_scalar,
        shared_secret,
        epoch,
    )

    client_tweak = derive_tweak(shared_secret, master_public_key, epoch)
    client_public_key = derive_public_key(master_public_key, client_tweak)

    assert server_result.public_key == client_public_key

    print(f"Epoch:                {epoch}")
    print(f"Master public key:    {master_public_key.hex()}")
    print(f"Derived tweak:        {server_result.tweak.hex()}")
    print(f"Derived private key:  {server_result.private_scalar.hex()}")
    print(f"Derived public key:   {server_result.public_key.hex()}")
    print(
        "Derived onion:       "
        f"{onion_address_from_public_key(server_result.public_key)}"
    )
    print("Public derivation matches private derivation: yes")


if __name__ == "__main__":
    main()
