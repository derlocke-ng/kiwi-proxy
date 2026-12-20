#!/usr/bin/env python3
"""Ask an ip-echo service what the world sees, through this namespace's forwarder.

`podman exec <gateway> kf-exitinfo [URL]` prints the service's JSON body. Run
inside the gateway so it measures every exit the same way, including a provider
exit on the rootless bridge that the host cannot reach.

`kf-exitinfo --out PATH URL` saves a body instead (a 200 of at least 1 KiB, written
atomically): how a gateway on a kiwi-server machine, with no host-side kiwi-proxy,
fetches its blocklists — through its own exit, like everything else. stdlib only.
"""

from __future__ import annotations

import os
import socket
import ssl
import sys
import time
from urllib.parse import urlparse

DEFAULT_URL = "https://ifconfig.co/json"
# What an answer may weigh and take, all of it: a server that goes on sending would
# fill this container's memory, and one that drips would never end.
LIST_LIMITS = (32 << 20, 300.0)  # bytes, seconds
INFO_LIMITS = (1 << 20, 60.0)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("forwarder closed the connection")
        buf += chunk
    return buf


def connect(host: str, port: int, timeout: float = 30.0) -> socket.socket:
    forwarder = int(os.environ.get("KF_FORWARDER_PORT", "1080"))
    sock = socket.create_connection(("127.0.0.1", forwarder), timeout=timeout)
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise OSError("forwarder refused the greeting")
    name = host.encode()
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
    reply = recv_exact(sock, 4)
    if reply[1] != 0x00:
        reasons = {
            1: "general failure at the exit",
            2: "not allowed by the exit's rules",
            3: "network unreachable at the exit — a tunnel exit whose tunnel is down fails closed",
            4: "host unreachable from the exit",
            5: "connection refused by the exit",
            6: "TTL expired",
            7: "command not supported",
            8: "address type not supported",
        }
        why = reasons.get(reply[1], f"code {reply[1]}")
        raise OSError(f"the exit refused {host}:{port}: {why}")
    recv_exact(sock, {0x01: 4, 0x04: 16}.get(reply[3], 0) + 2)
    return sock


def read_all(sock: socket.socket, most: int, seconds: float) -> bytes:
    end = time.monotonic() + seconds
    raw = bytearray()
    while True:
        left = end - time.monotonic()
        if left <= 0:
            raise OSError(f"the answer took longer than {seconds:.0f} s")
        sock.settimeout(min(30.0, left))
        chunk = sock.recv(65536)
        if not chunk:
            return bytes(raw)
        raw += chunk
        if len(raw) > most:
            raise OSError(f"the answer is larger than {most >> 20} MiB")


def body_of(raw: bytes) -> tuple[str, bytes]:
    """(status line, body) of an HTTP/1.1 answer; one that was cut off is refused."""
    head, _, body = raw.partition(b"\r\n\r\n")
    status, *fields = head.split(b"\r\n")
    said = {k.strip().lower(): v.strip().lower() for k, _, v in (f.partition(b":") for f in fields)}
    if b"chunked" in said.get(b"transfer-encoding", b""):
        body = dechunk(body)
    elif (length := said.get(b"content-length", b"")).isdigit() and len(body) < int(length):
        raise OSError("the answer ended early")
    return status.decode("latin-1"), body


def main(argv: list[str]) -> int:
    out = None
    if len(argv) > 2 and argv[1] == "--out":
        out, argv = argv[2], [argv[0], *argv[3:]]
    url = urlparse(argv[1] if len(argv) > 1 else DEFAULT_URL)
    host = url.hostname or ""
    port = url.port or (443 if url.scheme == "https" else 80)
    try:
        sock = connect(host, port)
        if url.scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        sock.sendall(
            f"GET {url.path or '/'} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.0\r\n"
            "Accept: application/json\r\nConnection: close\r\n\r\n".encode()
        )
        raw = read_all(sock, *(LIST_LIMITS if out else INFO_LIMITS))
        sock.close()
        status, body = body_of(raw)
    except OSError as exc:
        print(f"kf-exitinfo: {exc}", file=sys.stderr)
        return 1
    said = "".join(c if c.isprintable() else "?" for c in status)
    if out is None:
        if " 200 " not in status + " ":  # a refusal is said, not printed as the answer
            print(
                f"kf-exitinfo: {url.geturl()}: {said} ({len(body)} bytes)",
                file=sys.stderr,
            )
            return 1
        sys.stdout.write(body.decode("utf-8", "replace"))
        return 0
    if " 200 " not in status + " " or len(body) < 1024:
        print(
            f"kf-exitinfo: {url.geturl()}: {said} ({len(body)} bytes)",
            file=sys.stderr,
        )
        return 1
    tmp = out + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(body)
    os.replace(tmp, out)
    return 0


def dechunk(body: bytes) -> bytes:
    out = bytearray()
    at = 0
    while True:
        end = body.find(b"\r\n", at)
        try:
            n = int(body[at:end].split(b";")[0], 16) if end >= 0 else -1
        except ValueError:
            n = -1
        if n < 0 or end + 2 + n > len(body):
            raise OSError("the answer ended early")
        if n == 0:
            return bytes(out)
        out += body[end + 2 : end + 2 + n]
        at = end + 2 + n + 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
