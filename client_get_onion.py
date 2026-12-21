"""Calculate rotating onion addresses using only client-side material."""

from __future__ import annotations

import argparse
import base64
import json
import time
from pathlib import Path

from tor_rotation import (
    derive_public_key,
    derive_tweak,
    onion_address_from_public_key,
)

STATE_VERSION = 1


def decode_field(value: object, expected_size: int, name: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a Base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError(f"{name} is not valid Base64") from exc
    if len(raw) != expected_size:
        raise ValueError(f"{name} must decode to {expected_size} bytes")
    return raw


def load_client_state(path: Path) -> tuple[bytes, bytes, int]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("version") != STATE_VERSION:
        raise ValueError("unsupported client-state version")

    master_public = decode_field(
        payload.get("master_public_key"), 32, "master_public_key"
    )
    client_secret = decode_field(
        payload.get("client_derivation_secret"),
        32,
        "client_derivation_secret",
    )
    interval = payload.get("interval_seconds")
    if not isinstance(interval, int) or interval <= 0:
        raise ValueError("interval_seconds must be a positive integer")

    return master_public, client_secret, interval


def address_for_epoch(master_public: bytes, client_secret: bytes, epoch: int) -> str:
    tweak = derive_tweak(client_secret, master_public, epoch)
    public_key = derive_public_key(master_public, tweak)
    return onion_address_from_public_key(public_key)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Calculate current and neighboring rotating onion addresses"
    )
    parser.add_argument(
        "--client-state",
        type=Path,
        default=Path("phase3_client_state.json"),
    )
    parser.add_argument("--epoch", type=int, default=None)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    master_public, client_secret, interval = load_client_state(args.client_state)

    epoch = args.epoch
    if epoch is None:
        epoch = int(time.time()) // interval
    if epoch < 0:
        raise SystemExit("--epoch must not be negative")

    if epoch > 0:
        print(
            f"Previous [{epoch - 1}]: "
            f"{address_for_epoch(master_public, client_secret, epoch - 1)}"
        )
    print(
        f"Current  [{epoch}]: "
        f"{address_for_epoch(master_public, client_secret, epoch)}"
    )
    print(
        f"Next     [{epoch + 1}]: "
        f"{address_for_epoch(master_public, client_secret, epoch + 1)}"
    )


if __name__ == "__main__":
    main()
