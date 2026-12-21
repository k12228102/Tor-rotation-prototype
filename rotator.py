"""Continuously rotate deterministic ephemeral Tor onion services."""

from __future__ import annotations

import argparse
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path

from stem import ControllerError, SocketError
from stem.connection import AuthenticationFailure
from stem.control import Controller

from tor_rotation import derive_tor_epoch_key
from tor_rotation.rotation import (
    RotationWindow,
    rotation_window,
    seconds_until_schedule_change,
    validate_rotation_parameters,
)
from tor_rotation.state import (
    DEFAULT_INTERVAL_SECONDS,
    create_state,
    load_server_state,
    update_state_interval,
)

LOGGER = logging.getLogger("tor-rotation")


@dataclass(frozen=True)
class ActiveService:
    """One onion identity currently owned by the control connection."""

    epoch: int
    service_id: str
    onion_address: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Rotate deterministic ED25519-V3 ephemeral onion services"
    )
    parser.add_argument("--control-host", default="127.0.0.1")
    parser.add_argument("--control-port", type=int, default=9051)
    parser.add_argument("--password-env", default="TOR_CONTROL_PASSWORD")
    parser.add_argument("--virtual-port", type=int, default=80)
    parser.add_argument("--target", default="127.0.0.1:8080")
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
    parser.add_argument(
        "--interval",
        type=int,
        default=None,
        help="Epoch length. By default the value stored in the state is used.",
    )
    parser.add_argument(
        "--update-state-interval",
        action="store_true",
        help="Write a changed --interval to both state files.",
    )
    parser.add_argument("--overlap", type=int, default=60)
    parser.add_argument("--prepublish", type=int, default=60)
    parser.add_argument("--poll-interval", type=float, default=5.0)
    parser.add_argument("--reconnect-delay", type=float, default=5.0)
    parser.add_argument("--await-publication", action="store_true")
    parser.add_argument("--log-file", type=Path, default=Path("rotator.log"))
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the current schedule without connecting to Tor.",
    )
    return parser.parse_args()


def setup_logging(log_file: Path, verbose: bool) -> None:
    """Configure stdout and a private log file without logging secrets."""

    level = logging.DEBUG if verbose else logging.INFO
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
    formatter.converter = time.gmtime

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)

    log_file.parent.mkdir(parents=True, exist_ok=True)
    if not log_file.exists():
        log_file.touch(mode=0o600)
    os.chmod(log_file, 0o600)
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setFormatter(formatter)

    LOGGER.setLevel(level)
    LOGGER.handlers.clear()
    LOGGER.addHandler(stream_handler)
    LOGGER.addHandler(file_handler)
    LOGGER.propagate = False


def authenticate(controller: Controller, password_env: str) -> None:
    """Authenticate with a password when supplied, otherwise use SAFECOOKIE."""

    password = os.environ.get(password_env)
    if password:
        controller.authenticate(password=password)
    else:
        controller.authenticate()


def role_for_epoch(epoch: int, window: RotationWindow) -> str:
    """Return a human-readable role for logging."""

    if epoch == window.current_epoch:
        return "current"
    if epoch == window.current_epoch - 1:
        return "previous"
    if epoch == window.current_epoch + 1:
        return "next"
    return "auxiliary"


def create_service(
    controller: Controller,
    state: dict[str, object],
    epoch: int,
    window: RotationWindow,
    args: argparse.Namespace,
) -> ActiveService:
    """Derive, import, and verify one Tor onion identity."""

    derived = derive_tor_epoch_key(
        state["master_private_scalar"],
        state["client_derivation_secret"],
        state["master_prf_secret"],
        epoch,
    )
    service = controller.create_ephemeral_hidden_service(
        {args.virtual_port: args.target},
        key_type="ED25519-V3",
        key_content=derived.keyblob,
        await_publication=args.await_publication,
    )

    if service.service_id != derived.service_id:
        try:
            controller.remove_ephemeral_hidden_service(service.service_id)
        finally:
            raise RuntimeError(
                "Tor returned a service ID that differs from the derived public key"
            )

    active = ActiveService(
        epoch=epoch,
        service_id=service.service_id,
        onion_address=derived.onion_address,
    )
    LOGGER.info(
        "event=create epoch=%d role=%s onion=%s publication_wait=%s",
        epoch,
        role_for_epoch(epoch, window),
        active.onion_address,
        args.await_publication,
    )
    return active


def remove_service(
    controller: Controller,
    active: ActiveService,
    reason: str,
) -> None:
    """Remove one service and log only public metadata."""

    removed = controller.remove_ephemeral_hidden_service(active.service_id)
    if not removed:
        LOGGER.warning(
            "event=remove-missing epoch=%d onion=%s reason=%s",
            active.epoch,
            active.onion_address,
            reason,
        )
        return

    LOGGER.info(
        "event=remove epoch=%d onion=%s reason=%s",
        active.epoch,
        active.onion_address,
        reason,
    )


def reconcile_services(
    controller: Controller,
    state: dict[str, object],
    active: dict[int, ActiveService],
    window: RotationWindow,
    args: argparse.Namespace,
) -> None:
    """Create all required services before removing any obsolete service."""

    desired = set(window.desired_epochs)
    missing = desired.difference(active)

    # Create the current service first, then the closest neighboring epochs.
    creation_order = sorted(
        missing,
        key=lambda epoch: (
            epoch != window.current_epoch,
            abs(epoch - window.current_epoch),
            epoch,
        ),
    )
    for epoch in creation_order:
        active[epoch] = create_service(controller, state, epoch, window, args)

    obsolete = sorted(set(active).difference(desired))
    for epoch in obsolete:
        service = active[epoch]
        remove_service(controller, service, "outside-rotation-window")
        del active[epoch]


def synchronize_active_services(
    controller: Controller,
    active: dict[int, ActiveService],
) -> None:
    """Forget services that are no longer visible to this controller."""

    visible = set(controller.list_ephemeral_hidden_services())
    missing_epochs = [
        epoch
        for epoch, service in active.items()
        if service.service_id not in visible
    ]
    for epoch in missing_epochs:
        service = active.pop(epoch)
        LOGGER.warning(
            "event=service-disappeared epoch=%d onion=%s action=recreate",
            service.epoch,
            service.onion_address,
        )


def cleanup_services(
    controller: Controller,
    active: dict[int, ActiveService],
) -> None:
    """Best-effort cleanup when the process exits normally."""

    for epoch in sorted(active, reverse=True):
        service = active[epoch]
        try:
            remove_service(controller, service, "rotator-shutdown")
        except Exception as exc:
            LOGGER.warning(
                "event=cleanup-failed epoch=%d onion=%s error=%s",
                service.epoch,
                service.onion_address,
                type(exc).__name__,
            )
    active.clear()


def run_controller_session(
    controller: Controller,
    state: dict[str, object],
    interval: int,
    args: argparse.Namespace,
) -> None:
    """Keep one control connection alive and reconcile on schedule changes."""

    active: dict[int, ActiveService] = {}
    last_schedule: tuple[int, frozenset[int]] | None = None

    try:
        while True:
            now = time.time()
            window = rotation_window(
                now,
                interval,
                args.overlap,
                args.prepublish,
                origin_unix=0,
            )

            schedule = (window.current_epoch, window.desired_epochs)
            if schedule != last_schedule:
                LOGGER.info(
                    "event=schedule current_epoch=%d desired_epochs=%s "
                    "seconds_into_epoch=%.3f seconds_until_boundary=%.3f",
                    window.current_epoch,
                    ",".join(str(value) for value in sorted(window.desired_epochs)),
                    window.seconds_into_epoch,
                    window.seconds_until_boundary,
                )
                last_schedule = schedule

            synchronize_active_services(controller, active)
            reconcile_services(controller, state, active, window, args)

            until_change = seconds_until_schedule_change(
                now,
                interval,
                args.overlap,
                args.prepublish,
                origin_unix=0,
            )
            sleep_seconds = min(args.poll_interval, max(0.1, until_change))
            time.sleep(sleep_seconds)
    finally:
        cleanup_services(controller, active)


def resolve_state_and_interval(args: argparse.Namespace) -> tuple[dict[str, object], int]:
    """Load existing state or create a new matching server/client pair."""

    server_exists = args.server_state.exists()
    client_exists = args.client_state.exists()
    if server_exists != client_exists:
        raise SystemExit(
            "Server and client state must either both exist or both be absent."
        )

    if not server_exists:
        interval = args.interval or DEFAULT_INTERVAL_SECONDS
        state = create_state(args.server_state, args.client_state, interval)
        LOGGER.info(
            "event=state-created server=%s client=%s interval=%d",
            args.server_state,
            args.client_state,
            interval,
        )
        return state, interval

    state = load_server_state(args.server_state)
    stored_interval = state["interval_seconds"]
    requested_interval = args.interval or stored_interval

    if requested_interval != stored_interval:
        if not args.update_state_interval:
            raise SystemExit(
                f"State uses interval {stored_interval}, but --interval is "
                f"{requested_interval}. Add --update-state-interval to update "
                "both server and client state files."
            )
        update_state_interval(
            args.server_state,
            args.client_state,
            requested_interval,
        )
        state = load_server_state(args.server_state)
        LOGGER.info(
            "event=interval-updated old=%d new=%d",
            stored_interval,
            requested_interval,
        )

    return state, requested_interval


def print_dry_run(interval: int, args: argparse.Namespace) -> None:
    """Display the current epoch roles without opening a control connection."""

    now = time.time()
    window = rotation_window(
        now,
        interval,
        args.overlap,
        args.prepublish,
        origin_unix=0,
    )
    print(f"Current epoch:          {window.current_epoch}")
    print(
        "Desired epochs:         "
        + ", ".join(str(value) for value in sorted(window.desired_epochs))
    )
    print(f"Seconds into epoch:     {window.seconds_into_epoch:.3f}")
    print(f"Seconds to boundary:    {window.seconds_until_boundary:.3f}")


def main() -> None:
    args = parse_args()
    setup_logging(args.log_file, args.verbose)

    if args.poll_interval <= 0:
        raise SystemExit("--poll-interval must be greater than zero")
    if args.reconnect_delay <= 0:
        raise SystemExit("--reconnect-delay must be greater than zero")

    state, interval = resolve_state_and_interval(args)
    try:
        validate_rotation_parameters(interval, args.overlap, args.prepublish)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    if args.dry_run:
        print_dry_run(interval, args)
        return

    LOGGER.info(
        "event=rotator-start interval=%d overlap=%d prepublish=%d target=%s "
        "virtual_port=%d",
        interval,
        args.overlap,
        args.prepublish,
        args.target,
        args.virtual_port,
    )

    try:
        while True:
            try:
                with Controller.from_port(
                    address=args.control_host,
                    port=args.control_port,
                ) as controller:
                    authenticate(controller, args.password_env)
                    LOGGER.info(
                        "event=tor-connected version=%s",
                        controller.get_version(),
                    )
                    run_controller_session(controller, state, interval, args)
            except AuthenticationFailure as exc:
                raise SystemExit(
                    "Tor control authentication failed. Check CookieAuthentication, "
                    "cookie permissions, or TOR_CONTROL_PASSWORD."
                ) from exc
            except (SocketError, ControllerError, OSError) as exc:
                LOGGER.error(
                    "event=tor-disconnected error=%s reconnect_in=%.1f",
                    type(exc).__name__,
                    args.reconnect_delay,
                )
                time.sleep(args.reconnect_delay)
    except KeyboardInterrupt:
        LOGGER.info("event=rotator-stop reason=keyboard-interrupt")


if __name__ == "__main__":
    main()
