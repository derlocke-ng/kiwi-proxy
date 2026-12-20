"""kf-exitinfo: the gateway's own fetch through its forwarder (exit measurement,
and the blocklists of a kiwi-server gateway)."""

from __future__ import annotations

import importlib.util
import socket
import threading
from pathlib import Path

import pytest

SRC = Path(__file__).parents[2] / "containers" / "gateway" / "exitinfo.py"
spec = importlib.util.spec_from_file_location("kf_exitinfo", SRC)
assert spec and spec.loader
xi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xi)


def fake_forwarder(response: bytes) -> int:
    """A SOCKS5 server that answers one HTTP request with `response`."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve() -> None:
        conn, _ = srv.accept()
        with conn:
            conn.recv(3)
            conn.sendall(b"\x05\x00")
            head = conn.recv(5)
            conn.recv(head[4] + 2)
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            conn.recv(65536)
            conn.sendall(response)
        srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]


def test_saves_a_list_atomically(tmp_path, monkeypatch):
    body = b"ads.example\n" * 200
    port = fake_forwarder(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    monkeypatch.setenv("KF_FORWARDER_PORT", str(port))
    out = tmp_path / "list.txt"
    assert xi.main(["kf-exitinfo", "--out", str(out), "http://lists.example/domainswild2"]) == 0
    assert out.read_bytes() == body
    assert not (tmp_path / "list.txt.tmp").exists()


@pytest.mark.parametrize(
    "response",
    [b"HTTP/1.1 404 Not Found\r\n\r\n" + b"x" * 2048, b"HTTP/1.1 200 OK\r\n\r\ntiny"],
)
def test_refuses_an_error_or_a_stub(tmp_path, monkeypatch, response):
    monkeypatch.setenv("KF_FORWARDER_PORT", str(fake_forwarder(response)))
    out = tmp_path / "list.txt"
    out.write_text("previous\n")
    assert xi.main(["kf-exitinfo", "--out", str(out), "http://lists.example/x"]) == 1
    assert out.read_text() == "previous\n"  # a failed fetch keeps the old list


def test_a_refusal_is_said_not_printed_as_the_answer(monkeypatch, capsys):
    port = fake_forwarder(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n")
    monkeypatch.setenv("KF_FORWARDER_PORT", str(port))
    assert xi.main(["kf-exitinfo", "http://ip.example/json"]) == 1
    got = capsys.readouterr()
    assert got.out == "" and "429 Too Many Requests" in got.err and "ip.example" in got.err


def test_prints_the_exit_info(monkeypatch, capsys):
    body = b'{"ip": "198.51.100.7"}'
    port = fake_forwarder(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n16\r\n" + body + b"\r\n0\r\n\r\n"
    )
    monkeypatch.setenv("KF_FORWARDER_PORT", str(port))
    assert xi.main(["kf-exitinfo", "http://ip.example/json"]) == 0
    assert capsys.readouterr().out == body.decode()


def _fetch(tmp_path, monkeypatch, response: bytes) -> tuple[int, str]:
    monkeypatch.setenv("KF_FORWARDER_PORT", str(fake_forwarder(response)))
    out = tmp_path / "list.txt"
    out.write_text("previous\n")
    return xi.main(["kf-exitinfo", "--out", str(out), "http://lists.example/x"]), out.read_text()


def _chunked(body: bytes, size: int = 700) -> bytes:
    parts = [body[i : i + size] for i in range(0, len(body), size)]
    return b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts)


HEAD = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"


def test_an_answer_over_the_limit_keeps_the_list_there(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(xi, "LIST_LIMITS", (1 << 20, 30.0))
    rc, kept = _fetch(tmp_path, monkeypatch, b"HTTP/1.1 200 OK\r\n\r\n" + b"x.example\n" * 200_000)
    assert rc == 1 and kept == "previous\n"
    assert "larger than 1 MiB" in capsys.readouterr().err


def test_an_answer_that_never_ends_is_given_up(monkeypatch):
    a, b = socket.socketpair()
    stop = threading.Event()

    def drip() -> None:
        while not stop.wait(0.02):
            b.send(b"x")

    threading.Thread(target=drip, daemon=True).start()
    with pytest.raises(OSError, match="longer than|timed out"):
        xi.read_all(a, 1 << 20, 0.3)
    stop.set()


def test_a_chunked_list_comes_whole_or_not_at_all(tmp_path, monkeypatch):
    body = b"ads.example\n" * 500
    rc, got = _fetch(tmp_path, monkeypatch, HEAD + _chunked(body) + b"0\r\n\r\n")
    assert rc == 0 and got.encode() == body
    rc, got = _fetch(tmp_path, monkeypatch, HEAD + _chunked(body))
    assert rc == 1 and got == "previous\n", "cut off: half a blocklist is not one"
    rc, got = _fetch(
        tmp_path, monkeypatch, b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n" + body
    )
    assert rc == 1 and got == "previous\n"
