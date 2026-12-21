"""Create an ephemeral onion service from the phase-2 derived scalar."""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import time
from pathlib import Path

from nacl.bindings import crypto_core_ed25519_scalar_reduce
from stem import SocketError
from stem.connection import AuthenticationFailure
from stem.control import Controller

from tor_rotation import derive_tor_epoch_key, public_key_from_scalar

STATE_VERSION = 1


def b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64decode(value: str, expected_size: int, name: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError(f"{name} is not valid Base64") from exc
    if len(raw) != expected_size:
        raise ValueError(f"{name} must decode to {expected_size} bytes")
    return raw


def random_scalar() -> bytes:
    while True:
        scalar = crypto_core_ed25519_scalar_reduce(secrets.token_bytes(64))
        if scalar != b"\x00" * 32:
            return scalar


def write_private_json(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def create_state(server_path: Path, client_path: Path, interval: int) -> dict[str, bytes]:
    master_private = random_scalar()
    master_public = public_key_from_scalar(master_private)
    client_secret = secrets.token_bytes(32)
    master_prf_secret = secrets.token_bytes(32)

    server_payload = {
        "version": STATE_VERSION,
        "master_private_scalar": b64encode(master_private),
        "master_prf_secret": b64encode(master_prf_secret),
        "client_derivation_secret": b64encode(client_secret),
        "interval_seconds": interval,
    }
    client_payload = {
        "version": STATE_VERSION,
        "master_public_key": b64encode(master_public),
        "client_derivation_secret": b64encode(client_secret),
        "interval_seconds": interval,
    }

    write_private_json(server_path, server_payload)
    write_private_json(client_path, client_payload)
    return {
        "master_private_scalar": master_private,
        "master_prf_secret": master_prf_secret,
        "client_derivation_secret": client_secret,
    }


def load_state(path: Path) -> dict[str, bytes]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("version") != STATE_VERSION:
        raise ValueError("unsupported state-file version")

    interval = payload.get("interval_seconds")
    if not isinstance(interval, int) or interval <= 0:
        raise ValueError("interval_seconds must be a positive integer")

    return {
        "master_private_scalar": b64decode(
            payload["master_private_scalar"], 32, "master_private_scalar"
        ),
        "master_prf_secret": b64decode(
            payload["master_prf_secret"], 32, "master_prf_secret"
        ),
        "client_derivation_secret": b64decode(
            payload["client_derivation_secret"], 32, "client_derivation_secret"
        ),
        "interval_seconds": interval,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Launch a Tor service from a deterministically derived KeyBlob"
    )
    parser.add_argument("--control-host", default="127.0.0.1")
    parser.add_argument("--control-port", type=int, default=9051)
    parser.add_argument("--password-env", default="TOR_CONTROL_PASSWORD")
    parser.add_argument("--virtual-port", type=int, default=80)
    parser.add_argument("--target", default="127.0.0.1:8080")
    parser.add_argument("--interval", type=int, default=3600)
    parser.add_argument("--epoch", type=int, default=None)
    parser.add_argument(
        "--server-state",
        type=Path,
        default=Path("phase3_server_state.json"),
    )
    parser.add_argument(
        "--client-state",
        type=Path,
        default=Path("phase3_client_state.json"),
    )
    parser.add_argument("--await-publication", action="store_true")
    parser.add_argument(
        "--hold",
        action="store_true",
        help="Keep the onion service active until Ctrl+C",
    )
    return parser.parse_args()


def authenticate(controller: Controller, password_env: str) -> None:
    password = os.environ.get(password_env)
    if password:
        controller.authenticate(password=password)
    else:
        controller.authenticate()


def main() -> None:
    args = parse_args()
    if args.interval <= 0:
        raise SystemExit("--interval must be greater than zero")

    if args.server_state.exists():
        state = load_state(args.server_state)
        stored_interval = state["interval_seconds"]
        if stored_interval != args.interval:
            raise SystemExit(
                f"State uses interval {stored_interval}, but --interval is {args.interval}"
            )
    else:
        state = create_state(args.server_state, args.client_state, args.interval)
        state["interval_seconds"] = args.interval
        print(f"Created server state:  {args.server_state} (mode 0600)")
        print(f"Created client state:  {args.client_state} (mode 0600)")

    epoch = args.epoch
    if epoch is None:
        epoch = int(time.time()) // args.interval

    derived = derive_tor_epoch_key(
        state["master_private_scalar"],
        state["client_derivation_secret"],
        state["master_prf_secret"],
        epoch,
    )

    try:
        with Controller.from_port(
            address=args.control_host,
            port=args.control_port,
        ) as controller:
            authenticate(controller, args.password_env)
            service = controller.create_ephemeral_hidden_service(
                {args.virtual_port: args.target},
                key_type="ED25519-V3",
                key_content=derived.keyblob,
                await_publication=args.await_publication,
            )

            print(f"Epoch:                 {epoch}")
            print(f"Expected service ID:   {derived.service_id}")
            print(f"Tor service ID:        {service.service_id}")

            if service.service_id != derived.service_id:
                raise RuntimeError(
                    "Tor's service ID differs from the phase-2 derived public key"
                )

            print(f"Onion address:         {derived.onion_address}")
            print("Phase 3B result:        PASS")

            if args.hold:
                print("Service is active. Press Ctrl+C to remove it.")
                try:
                    while True:
                        time.sleep(3600)
                except KeyboardInterrupt:
                    pass

            controller.remove_ephemeral_hidden_service(service.service_id)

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
