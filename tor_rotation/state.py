"""Persistent state helpers for the rotating onion prototype."""

from __future__ import annotations

import base64
import json
import os
import secrets
from pathlib import Path

from nacl.bindings import crypto_core_ed25519_scalar_reduce

from .derive import public_key_from_scalar

STATE_VERSION = 1
DEFAULT_INTERVAL_SECONDS = 3600


def b64encode(value: bytes) -> str:
    """Encode bytes as strict ASCII Base64."""

    return base64.b64encode(value).decode("ascii")


def b64decode(value: object, expected_size: int, name: str) -> bytes:
    """Decode and validate one Base64 state field."""

    if not isinstance(value, str):
        raise ValueError(f"{name} must be a Base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError(f"{name} is not valid Base64") from exc
    if len(raw) != expected_size:
        raise ValueError(f"{name} must decode to {expected_size} bytes")
    return raw


def random_scalar() -> bytes:
    """Generate a non-zero scalar reduced modulo the Ed25519 group order."""

    while True:
        scalar = crypto_core_ed25519_scalar_reduce(secrets.token_bytes(64))
        if scalar != b"\x00" * 32:
            return scalar


def write_private_json(path: Path, payload: dict[str, object]) -> None:
    """Write JSON atomically enough for this prototype and force mode 0600."""

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(path)
    os.chmod(path, 0o600)


def create_state(
    server_path: Path,
    client_path: Path,
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
) -> dict[str, object]:
    """Create matching server and client state files."""

    if interval_seconds <= 0:
        raise ValueError("interval_seconds must be greater than zero")
    if server_path.exists() or client_path.exists():
        raise FileExistsError("refusing to overwrite an existing state file")

    master_private = random_scalar()
    master_public = public_key_from_scalar(master_private)
    client_secret = secrets.token_bytes(32)
    master_prf_secret = secrets.token_bytes(32)

    server_payload: dict[str, object] = {
        "version": STATE_VERSION,
        "master_private_scalar": b64encode(master_private),
        "master_prf_secret": b64encode(master_prf_secret),
        "client_derivation_secret": b64encode(client_secret),
        "interval_seconds": interval_seconds,
    }
    client_payload: dict[str, object] = {
        "version": STATE_VERSION,
        "master_public_key": b64encode(master_public),
        "client_derivation_secret": b64encode(client_secret),
        "interval_seconds": interval_seconds,
    }

    write_private_json(server_path, server_payload)
    write_private_json(client_path, client_payload)
    return load_server_state(server_path)


def _read_payload(path: Path, label: str) -> dict[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"{label} does not exist: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} is not valid JSON: {path}") from exc

    if not isinstance(payload, dict):
        raise ValueError(f"{label} must contain a JSON object")
    if payload.get("version") != STATE_VERSION:
        raise ValueError(f"unsupported {label} version")
    return payload


def _read_interval(payload: dict[str, object]) -> int:
    interval = payload.get("interval_seconds")
    if not isinstance(interval, int) or isinstance(interval, bool) or interval <= 0:
        raise ValueError("interval_seconds must be a positive integer")
    return interval


def load_server_state(path: Path) -> dict[str, object]:
    """Load private server material without printing any secret field."""

    payload = _read_payload(path, "server state")
    return {
        "master_private_scalar": b64decode(
            payload.get("master_private_scalar"), 32, "master_private_scalar"
        ),
        "master_prf_secret": b64decode(
            payload.get("master_prf_secret"), 32, "master_prf_secret"
        ),
        "client_derivation_secret": b64decode(
            payload.get("client_derivation_secret"),
            32,
            "client_derivation_secret",
        ),
        "interval_seconds": _read_interval(payload),
    }


def load_client_state(path: Path) -> dict[str, object]:
    """Load the material an authorized client needs for public derivation."""

    payload = _read_payload(path, "client state")
    return {
        "master_public_key": b64decode(
            payload.get("master_public_key"), 32, "master_public_key"
        ),
        "client_derivation_secret": b64decode(
            payload.get("client_derivation_secret"),
            32,
            "client_derivation_secret",
        ),
        "interval_seconds": _read_interval(payload),
    }


def update_state_interval(
    server_path: Path,
    client_path: Path,
    interval_seconds: int,
) -> None:
    """Update the interval in both state files without changing key material."""

    if interval_seconds <= 0:
        raise ValueError("interval_seconds must be greater than zero")

    server_payload = _read_payload(server_path, "server state")
    client_payload = _read_payload(client_path, "client state")

    server_secret = b64decode(
        server_payload.get("client_derivation_secret"),
        32,
        "server client_derivation_secret",
    )
    client_secret = b64decode(
        client_payload.get("client_derivation_secret"),
        32,
        "client client_derivation_secret",
    )
    if not secrets.compare_digest(server_secret, client_secret):
        raise ValueError("server and client state contain different derivation secrets")

    expected_public = public_key_from_scalar(
        b64decode(
            server_payload.get("master_private_scalar"),
            32,
            "master_private_scalar",
        )
    )
    actual_public = b64decode(
        client_payload.get("master_public_key"), 32, "master_public_key"
    )
    if not secrets.compare_digest(expected_public, actual_public):
        raise ValueError("server and client state do not belong to the same master key")

    server_payload["interval_seconds"] = interval_seconds
    client_payload["interval_seconds"] = interval_seconds
    write_private_json(server_path, server_payload)
    write_private_json(client_path, client_payload)
