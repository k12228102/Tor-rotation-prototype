"""Test whether a TCP connection to an onion service can be established through Tor."""

from __future__ import annotations

import argparse
import socket
from dataclasses import dataclass


SOCKS5_REPLY_MESSAGES = {
    0x00: "succeeded",
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


@dataclass(frozen=True)
class ConnectionResult:
    """Public result of one SOCKS connection attempt."""

    onion_address: str
    port: int


def _recv_exact(sock: socket.socket, size: int, stage: str) -> bytes:
    """Receive exactly size bytes and report which SOCKS stage timed out."""

    chunks: list[bytes] = []
    remaining = size
    while remaining:
        try:
            chunk = sock.recv(remaining)
        except socket.timeout as exc:
            raise TimeoutError(f"timeout while waiting for {stage}") from exc
        if not chunk:
            raise ConnectionError(
                f"SOCKS connection closed unexpectedly while waiting for {stage}"
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _consume_bound_address(sock: socket.socket, address_type: int) -> None:
    """Consume the bound-address field from a successful SOCKS5 response."""

    if address_type == 0x01:
        _recv_exact(sock, 4, "SOCKS bound IPv4 address")
    elif address_type == 0x03:
        length = _recv_exact(sock, 1, "SOCKS bound-domain length")[0]
        _recv_exact(sock, length, "SOCKS bound-domain address")
    elif address_type == 0x04:
        _recv_exact(sock, 16, "SOCKS bound IPv6 address")
    else:
        raise ConnectionError(f"SOCKS server returned unknown address type {address_type}")

    _recv_exact(sock, 2, "SOCKS bound port")


def test_onion_connection(
    onion_address: str,
    port: int = 80,
    *,
    socks_host: str = "127.0.0.1",
    socks_port: int = 9050,
    timeout: float = 30.0,
) -> ConnectionResult:
    """Establish only a TCP connection to an onion service through Tor SOCKS5.

    No application payload is transmitted after Tor confirms the CONNECT request.
    """

    host = onion_address.removesuffix(".onion") + ".onion"
    encoded_host = host.encode("ascii")
    if len(encoded_host) > 255:
        raise ValueError("onion address is too long for a SOCKS5 domain request")
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    try:
        sock = socket.create_connection((socks_host, socks_port), timeout=timeout)
    except socket.timeout as exc:
        raise TimeoutError(
            f"timeout while connecting to Tor SOCKS proxy {socks_host}:{socks_port}"
        ) from exc
    except OSError as exc:
        raise ConnectionError(
            f"could not connect to Tor SOCKS proxy {socks_host}:{socks_port}: {exc}"
        ) from exc

    with sock:
        sock.settimeout(timeout)

        # SOCKS5 greeting: version 5, one method, no authentication.
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2, "SOCKS5 greeting response")
        if greeting[0] != 0x05:
            raise ConnectionError("SOCKS proxy returned an unsupported version")
        if greeting[1] == 0xFF:
            raise ConnectionError("SOCKS proxy rejected all authentication methods")
        if greeting[1] != 0x00:
            raise ConnectionError(
                f"SOCKS proxy selected unsupported authentication method {greeting[1]}"
            )

        request = (
            b"\x05"  # SOCKS version
            b"\x01"  # CONNECT command
            b"\x00"  # Reserved
            b"\x03"  # Domain-name address type
            + bytes([len(encoded_host)])
            + encoded_host
            + port.to_bytes(2, "big")
        )
        sock.sendall(request)

        # Tor does the descriptor lookup and onion-service handshake before replying.
        header = _recv_exact(sock, 4, "Tor onion CONNECT response")
        version, reply, _reserved, address_type = header
        if version != 0x05:
            raise ConnectionError("SOCKS proxy returned an unsupported response version")

        if reply != 0x00:
            reason = SOCKS5_REPLY_MESSAGES.get(reply, f"unknown error 0x{reply:02x}")
            raise ConnectionError(f"Tor could not establish the onion connection: {reason}")

        _consume_bound_address(sock, address_type)

    return ConnectionResult(onion_address=host, port=port)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Test a TCP connection to an onion service through Tor"
    )
    parser.add_argument("onion_address")
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--socks-host", default="127.0.0.1")
    parser.add_argument("--socks-port", type=int, default=9050)
    parser.add_argument("--timeout", type=float, default=30.0)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    try:
        result = test_onion_connection(
            args.onion_address,
            args.port,
            socks_host=args.socks_host,
            socks_port=args.socks_port,
            timeout=args.timeout,
        )
    except (OSError, ValueError, ConnectionError) as exc:
        print(f"Connection: FAIL ({exc})")
        raise SystemExit(1) from exc

    print(f"Onion:      {result.onion_address}")
    print(f"Port:       {result.port}")
    print("Connection: PASS")


if __name__ == "__main__":
    main()
