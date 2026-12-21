"""Create, decode, remove, and recreate a Tor ED25519-V3 ephemeral service."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path

from stem import SocketError
from stem.connection import AuthenticationFailure
from stem.control import Controller

from tor_rotation import decode_ed25519_v3_keyblob


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify Tor's ED25519-V3 KeyBlob format using an ephemeral service"
    )
    parser.add_argument("--control-host", default="127.0.0.1")
    parser.add_argument("--control-port", type=int, default=9051)
    parser.add_argument(
        "--password-env",
        default="TOR_CONTROL_PASSWORD",
        help="Environment variable containing the control password",
    )
    parser.add_argument("--virtual-port", type=int, default=80)
    parser.add_argument("--target", default="127.0.0.1:8080")
    parser.add_argument(
        "--key-file",
        type=Path,
        default=Path("phase3_tor_keyblob.txt"),
        help="File used to store the generated KeyBlob with mode 0600",
    )
    parser.add_argument(
        "--await-publication",
        action="store_true",
        help="Wait for descriptor publication before continuing",
    )
    return parser.parse_args()


def authenticate(controller: Controller, password_env: str) -> None:
    password = os.environ.get(password_env)
    if password:
        controller.authenticate(password=password)
    else:
        controller.authenticate()


def save_key(path: Path, key_type: str, keyblob: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{key_type}:{keyblob}\n", encoding="ascii")
    os.chmod(path, 0o600)


def main() -> None:
    args = parse_args()
    if not 1 <= args.control_port <= 65535:
        raise SystemExit("--control-port must be between 1 and 65535")
    if not 1 <= args.virtual_port <= 65535:
        raise SystemExit("--virtual-port must be between 1 and 65535")

    try:
        with Controller.from_port(
            address=args.control_host,
            port=args.control_port,
        ) as controller:
            authenticate(controller, args.password_env)
            print(f"Connected to Tor:      {controller.get_version()}")

            first = controller.create_ephemeral_hidden_service(
                {args.virtual_port: args.target},
                key_type="NEW",
                key_content="ED25519-V3",
                await_publication=args.await_publication,
            )

            if not first.private_key or not first.private_key_type:
                raise RuntimeError(
                    "Tor did not return a private key; do not use Flags=DiscardPK"
                )
            if first.private_key_type != "ED25519-V3":
                raise RuntimeError(
                    f"Tor returned unexpected key type {first.private_key_type!r}"
                )

            decoded = decode_ed25519_v3_keyblob(first.private_key)
            calculated_service_id = decoded.service_id
            key_fingerprint = hashlib.sha256(
                first.private_key.encode("ascii")
            ).hexdigest()[:16]

            print(f"Tor service ID:        {first.service_id}")
            print(f"Calculated service ID: {calculated_service_id}")
            print(f"Decoded KeyBlob bytes: 64")
            print(f"KeyBlob fingerprint:   {key_fingerprint}")

            if calculated_service_id != first.service_id:
                raise RuntimeError(
                    "The public key calculated from the KeyBlob does not match Tor"
                )

            save_key(args.key_file, first.private_key_type, first.private_key)
            print(f"Saved private KeyBlob: {args.key_file} (mode 0600)")

            if not controller.remove_ephemeral_hidden_service(first.service_id):
                raise RuntimeError("Tor did not remove the first ephemeral service")

            second = controller.create_ephemeral_hidden_service(
                {args.virtual_port: args.target},
                key_type=first.private_key_type,
                key_content=first.private_key,
                await_publication=args.await_publication,
            )

            print(f"Recreated service ID:  {second.service_id}")
            if second.service_id != first.service_id:
                raise RuntimeError("Reimporting the same KeyBlob changed the service ID")

            controller.remove_ephemeral_hidden_service(second.service_id)
            print("Phase 3A result:        PASS")

    except SocketError as exc:
        raise SystemExit(
            "Could not connect to Tor's ControlPort. Check that Tor is running "
            "and ControlPort 9051 is enabled."
        ) from exc
    except AuthenticationFailure as exc:
        raise SystemExit(
            "Tor control authentication failed. Check CookieAuthentication, "
            "file permissions, or TOR_CONTROL_PASSWORD."
        ) from exc


if __name__ == "__main__":
    main()
