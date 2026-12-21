"""Run an end-to-end test of deterministic Tor onion-service rotation."""

from __future__ import annotations

import argparse
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from client_get_onion import address_for_epoch, load_client_state
from onion_connect_test import test_onion_connection


class NullBackend:
    """Minimal local TCP service used only to prove connection establishment."""

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self._listener: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.host, self.port))
        listener.listen()
        listener.settimeout(0.5)
        self._listener = listener

        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        assert self._listener is not None
        while not self._stop.is_set():
            try:
                connection, _address = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            # Keep the TCP connection open briefly. No application data is sent.
            threading.Thread(
                target=self._hold_connection,
                args=(connection,),
                daemon=True,
            ).start()

    @staticmethod
    def _hold_connection(connection: socket.socket) -> None:
        try:
            time.sleep(1.0)
        finally:
            connection.close()

    def stop(self) -> None:
        self._stop.set()
        if self._listener is not None:
            self._listener.close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


class RotatorOutput:
    """Forward rotator output and expose basic readiness events."""

    def __init__(self, process: subprocess.Popen[str]) -> None:
        self.process = process
        self.connected = threading.Event()
        self.service_created = threading.Event()
        self._created_epochs: set[int] = set()
        self._condition = threading.Condition()
        self._thread = threading.Thread(target=self._read, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            print(f"[rotator] {line}", end="")
            if "event=tor-connected" in line:
                self.connected.set()
            if "event=create" in line:
                self.service_created.set()
                match = re.search(r"event=create epoch=(\d+)", line)
                if match:
                    with self._condition:
                        self._created_epochs.add(int(match.group(1)))
                        self._condition.notify_all()

    def wait_for_epoch_created(self, epoch: int, timeout: float) -> bool:
        """Wait until the rotator reports that a specific epoch service is ready."""

        deadline = time.monotonic() + timeout
        with self._condition:
            while epoch not in self._created_epochs:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(timeout=remaining)
            return True


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run a repeated end-to-end test of rotating onion addresses"
    )
    parser.add_argument("--rotator", type=Path, default=Path("rotator.py"))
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
    parser.add_argument("--interval", type=int, default=120)
    parser.add_argument("--tests", type=int, default=3)
    parser.add_argument(
        "--test-offset",
        type=float,
        default=30.0,
        help="Seconds after each epoch boundary at which the connection is tested.",
    )
    parser.add_argument("--overlap", type=int, default=30)
    parser.add_argument("--prepublish", type=int, default=60)
    parser.add_argument("--poll-interval", type=float, default=0.25)
    parser.add_argument("--control-host", default="127.0.0.1")
    parser.add_argument("--control-port", type=int, default=9051)
    parser.add_argument("--socks-host", default="127.0.0.1")
    parser.add_argument("--socks-port", type=int, default=9050)
    parser.add_argument("--onion-port", type=int, default=80)
    parser.add_argument("--backend-host", default="127.0.0.1")
    parser.add_argument("--backend-port", type=int, default=18080)
    parser.add_argument("--startup-timeout", type=float, default=120.0)
    parser.add_argument("--connection-timeout", type=float, default=30.0)
    parser.add_argument(
        "--retry-window",
        type=float,
        default=30.0,
        help="How long to retry a failed connection test within one epoch.",
    )
    parser.add_argument("--retry-delay", type=float, default=0.5)
    parser.add_argument(
        "--no-await-publication",
        action="store_true",
        help="Do not wait for Tor descriptor publication before testing.",
    )
    return parser.parse_args()


def validate_args(args: argparse.Namespace) -> None:
    if args.interval <= 0:
        raise SystemExit("--interval must be greater than zero")
    if args.tests <= 0:
        raise SystemExit("--tests must be greater than zero")
    if not 0 < args.test_offset < args.interval:
        raise SystemExit("--test-offset must be inside the epoch interval")
    if args.overlap < 0 or args.prepublish < 0:
        raise SystemExit("--overlap and --prepublish must not be negative")
    if args.overlap + args.prepublish >= args.interval:
        raise SystemExit("--overlap + --prepublish must be smaller than --interval")
    if args.poll_interval <= 0:
        raise SystemExit("--poll-interval must be greater than zero")
    if args.startup_timeout <= 0:
        raise SystemExit("--startup-timeout must be greater than zero")
    if args.connection_timeout <= 0:
        raise SystemExit("--connection-timeout must be greater than zero")
    if args.retry_window < 0 or args.retry_delay <= 0:
        raise SystemExit("retry timing values are invalid")


def prepare_test_state(
    source_server: Path,
    source_client: Path,
    test_directory: Path,
) -> tuple[Path, Path]:
    """Copy existing state into a temporary directory without modifying originals."""

    server_exists = source_server.exists()
    client_exists = source_client.exists()
    if server_exists != client_exists:
        raise RuntimeError(
            "The original server and client state must either both exist or both be absent."
        )

    test_server = test_directory / "server_state.json"
    test_client = test_directory / "client_state.json"

    if server_exists:
        shutil.copy2(source_server, test_server)
        shutil.copy2(source_client, test_client)

    return test_server, test_client


def wait_for_file(path: Path, process: subprocess.Popen[str], timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            raise RuntimeError(f"rotator exited with code {process.returncode}")
        time.sleep(0.1)
    raise TimeoutError(f"timed out waiting for {path}")


def sleep_until(unix_timestamp: float) -> None:
    """Sleep until a UNIX timestamp while avoiding a single long sleep."""

    while True:
        remaining = unix_timestamp - time.time()
        if remaining <= 0:
            return
        time.sleep(min(remaining, 0.25))


def connect_with_retries(
    onion_address: str,
    onion_port: int,
    *,
    socks_host: str,
    socks_port: int,
    connection_timeout: float,
    retry_window: float,
    retry_delay: float,
) -> tuple[bool, str | None]:
    """Attempt the Tor connection, optionally retrying transient failures."""

    deadline = time.monotonic() + retry_window
    last_error: str | None = None

    while True:
        try:
            test_onion_connection(
                onion_address,
                onion_port,
                socks_host=socks_host,
                socks_port=socks_port,
                timeout=connection_timeout,
            )
            return True, None
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)

        if time.monotonic() >= deadline:
            return False, last_error
        time.sleep(retry_delay)


def start_rotator(
    args: argparse.Namespace,
    rotator_path: Path,
    server_state: Path,
    client_state: Path,
    log_file: Path,
) -> subprocess.Popen[str]:
    command = [
        sys.executable,
        str(rotator_path),
        "--control-host",
        args.control_host,
        "--control-port",
        str(args.control_port),
        "--server-state",
        str(server_state),
        "--client-state",
        str(client_state),
        "--interval",
        str(args.interval),
        "--update-state-interval",
        "--overlap",
        str(args.overlap),
        "--prepublish",
        str(args.prepublish),
        "--poll-interval",
        str(args.poll_interval),
        "--reconnect-delay",
        "1.0",
        "--virtual-port",
        str(args.onion_port),
        "--target",
        f"{args.backend_host}:{args.backend_port}",
        "--log-file",
        str(log_file),
    ]
    if not args.no_await_publication:
        command.append("--await-publication")

    return subprocess.Popen(
        command,
        cwd=rotator_path.parent,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )


def stop_rotator(process: subprocess.Popen[str]) -> None:
    """Stop the rotator with SIGINT so its normal cleanup code can run."""

    if process.poll() is not None:
        return

    process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=10.0)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5.0)


def main() -> None:
    args = parse_args()
    validate_args(args)

    rotator_path = args.rotator.resolve()
    if not rotator_path.exists():
        raise SystemExit(f"rotator not found: {rotator_path}")

    backend = NullBackend(args.backend_host, args.backend_port)
    backend.start()

    process: subprocess.Popen[str] | None = None
    results: list[bool] = []
    tested_addresses: list[str] = []

    print("Integration Test")
    print("================")
    print(f"Epoch interval: {args.interval} seconds")
    print(f"Test offset:    {args.test_offset:.1f} seconds")
    print(f"Iterations:     {args.tests}")
    print()

    try:
        with tempfile.TemporaryDirectory(prefix="tor-rotation-test-") as temp_name:
            temp_dir = Path(temp_name)
            server_state, client_state = prepare_test_state(
                args.server_state,
                args.client_state,
                temp_dir,
            )
            log_file = temp_dir / "rotator.log"

            process = start_rotator(
                args,
                rotator_path,
                server_state,
                client_state,
                log_file,
            )
            output = RotatorOutput(process)
            output.start()

            wait_for_file(client_state, process, args.startup_timeout)
            if not output.connected.wait(timeout=args.startup_timeout):
                if process.poll() is not None:
                    raise RuntimeError(f"rotator exited with code {process.returncode}")
                raise TimeoutError("rotator did not connect to the Tor Control Port")

            master_public, client_secret, stored_interval = load_client_state(client_state)
            if stored_interval != args.interval:
                raise RuntimeError(
                    f"client state uses interval {stored_interval}, expected {args.interval}"
                )

            # Start with the next complete epoch so the rotator gets enough startup time.
            first_epoch = int(time.time()) // args.interval + 1

            for index in range(args.tests):
                expected_epoch = first_epoch + index
                test_time = expected_epoch * args.interval + args.test_offset
                sleep_until(test_time)

                publication_ready = output.wait_for_epoch_created(
                    expected_epoch, args.startup_timeout
                )
                actual_epoch = int(time.time()) // args.interval
                onion_address = address_for_epoch(
                    master_public,
                    client_secret,
                    expected_epoch,
                )

                rotated = not tested_addresses or onion_address != tested_addresses[-1]
                connected, error = connect_with_retries(
                    onion_address,
                    args.onion_port,
                    socks_host=args.socks_host,
                    socks_port=args.socks_port,
                    connection_timeout=args.connection_timeout,
                    retry_window=args.retry_window,
                    retry_delay=args.retry_delay,
                )

                epoch_matches = actual_epoch == expected_epoch
                passed = rotated and publication_ready and connected and epoch_matches
                results.append(passed)
                tested_addresses.append(onion_address)

                print(f"Test {index + 1}")
                print(f"Epoch:      {expected_epoch}")
                print(f"Onion:      {onion_address}")
                print(f"Rotation:    {'PASS' if rotated else 'FAIL'}")
                print(f"Publication: {'PASS' if publication_ready else 'FAIL'}")
                print(f"Time epoch:  {'PASS' if epoch_matches else 'FAIL'}")
                if connected:
                    print("Connection: PASS")
                else:
                    print(f"Connection: FAIL ({error})")
                print()

            passed_count = sum(results)
            print("================")
            print(f"Result: {passed_count}/{len(results)} PASS")

            if passed_count != len(results):
                raise SystemExit(1)
    finally:
        if process is not None:
            stop_rotator(process)
        backend.stop()


if __name__ == "__main__":
    main()
