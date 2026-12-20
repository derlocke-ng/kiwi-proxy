"""Lending an exit's SOCKS5 as a port on this machine's loopback, for one owner
at a time (Kiwi Hotspot), and giving it back.

    got = acquire(ex, "kiwi-hotspot")      # -> Acquired: handle, listener, mode, …
    relinquish(got.handle, "kiwi-hotspot")

- An exit with a loopback port of its own (no user) is used as it is.
- An exit whose host port is set up otherwise on purpose is refused.
- Otherwise the gateway gets a port for the session only: started with it when
  it is down, or started over when it runs with nobody in it. Nothing is saved
  in the exit (so nothing reaches a snapshot), and a gateway somebody is in is
  never restarted for it.
- With `password=True` the lent port asks for a user and a password made for the
  session, so no other user of this computer gets through it. They are in the
  Acquired, never in the exit. An exit's own port stays as its owner set it up.
- While a handle is open the gateway counts as held: release and reap leave it.
  Giving the last one back stops the gateway only when lending started it and
  nobody else holds it or is in it.

Handles live in the runtime directory, per exit id, so a renamed exit keeps
them; acquiring twice for the same owner gives back the same handle.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import time
import uuid
from dataclasses import asdict, dataclass, field

from . import gateway, paths, podman
from .models import Exit, Expose

LENT_LABEL = gateway.LENT_LABEL
LENT_WITH_PASSWORD = "password"  # noqa: S105 - the label's value, not one
LOOPBACK = ("127.0.0.1", "localhost")


class AcquireError(RuntimeError):
    pass


@dataclass(frozen=True)
class Acquired:
    handle: str
    exit_id: str
    exit: str
    owner: str
    listener: str  # 127.0.0.1:PORT
    mode: str  # sealed | tunnel | direct
    ready: bool
    temporary: bool  # the port was lent for this session (not the exit's own)
    started: bool  # lending started the gateway
    username: str = ""  # what the port asks for; "" when it asks for nothing
    password: str = field(default="", repr=False)

    def to_json(self) -> dict:
        return asdict(self)


def listening(port: int, timeout: float = 10.0) -> bool:
    """Does a SOCKS5 proxy answer on this machine's loopback? Asked with a greeting:
    podman's port forwarder accepts a connection even when nothing is behind it."""
    end = time.monotonic() + timeout
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"\x05\x01\x00")
                if s.recv(2)[:1] == b"\x05":
                    return True
        except OSError:
            pass
        if time.monotonic() >= end:
            return False
        time.sleep(0.2)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _dir(exit_id: str):
    return paths.runtime_dir() / "acquired" / exit_id


def handles(exit_id: str) -> list[dict]:
    d = _dir(exit_id)
    if not d.is_dir():
        return []
    out = []
    for f in sorted(d.glob("*.json")):
        try:
            out.append(json.loads(f.read_text()))
        except (OSError, ValueError):
            continue
    return out


def lent(exit_id: str) -> bool:
    """Is a port of this exit lent out (an open handle)?"""
    return bool(handles(exit_id))


def _write(rec: dict) -> None:
    d = _dir(rec["exit_id"])
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{rec['handle']}.json"
    fd = os.open(path.with_suffix(".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(rec))
    path.with_suffix(".tmp").replace(path)


def _acquired(ex: Exit, rec: dict) -> Acquired:
    return Acquired(
        handle=rec["handle"], exit_id=ex.id, exit=ex.name, owner=rec["owner"],
        listener=f"127.0.0.1:{rec['port']}", mode=gateway.mode(ex), ready=True,
        temporary=rec["temporary"], started=rec["started"],
        username=rec.get("username", ""), password=rec.get("password", ""),
    )  # fmt: skip


def acquire(ex: Exit, owner: str, *, password: bool = False) -> Acquired:
    name = paths.gateway_name(ex.id)
    with gateway.lifecycle(ex.id):
        for rec in handles(ex.id):  # the same owner again: the same handle
            if rec["owner"] == owner and podman.is_running(name):
                if rec.get("password") and not password:
                    raise AcquireError(f"{ex.name} is lent with a password; ask for it with one")
                return _acquired(ex, rec)
        user = made = ""
        if ex.expose:
            if ex.expose.username or ex.expose.bind not in LOOPBACK:
                raise AcquireError(
                    f"{ex.name}: its host port is set up differently on purpose "
                    f"({ex.expose.address}{', with a user' if ex.expose.username else ''}); "
                    "it is left as it is"
                )
            gw = _up(ex)
            port, temporary = ex.expose.port, False
        else:
            labels = podman.labels(name) if podman.is_running(name) else {}
            if labels.get(LENT_LABEL):
                # Lent already, to another owner: the same gateway, the same port, and
                # what that asks for.
                held = next((r for r in handles(ex.id) if r["temporary"]), {})
                user, made = held.get("username", ""), held.get("password", "")
                if made and not password:
                    raise AcquireError(
                        f"{ex.name} is lent to {held['owner']} with a password; ask for it with one"
                    )
                if labels[LENT_LABEL] == LENT_WITH_PASSWORD and not made:
                    raise AcquireError(f"{ex.name} is lent with a password nobody here knows")
                port = int(labels[paths.EXPOSE_LABEL].rsplit(":", 1)[1])
                gw = _up(ex)
            else:
                if labels:
                    users = gateway._running_dependents(name)
                    if users or gateway.held(ex.id):
                        who = ", ".join(users) if users else "kept up with `kiwi-proxy up`"
                        raise AcquireError(
                            f"{ex.name} is in use ({who}) without a port on this machine; it "
                            "is not restarted under them. Give it one of its own: kiwi-proxy "
                            f"set {ex.name} --expose 127.0.0.1:PORT, then up --replace"
                        )
                try:
                    port = free_port()
                except OSError as exc:
                    raise AcquireError(f"{ex.name}: no free port on this machine ({exc})") from None
                if password:
                    user, made = "lent", secrets.token_urlsafe(24)
                lent_port = Expose(
                    bind="127.0.0.1", port=port, username=user or None, has_password=bool(made)
                )
                gw = _up(
                    ex.model_copy(update={"expose": lent_port}),
                    labels={LENT_LABEL: LENT_WITH_PASSWORD if made else "1"},
                    expose_password=made or None,
                )
            temporary = True
        if not listening(port):
            # Not ready, whatever was started: undo it rather than lend a dead port.
            if not (gw.reused or gateway.held(ex.id) or gateway._running_dependents(name)):
                gateway._down(ex.id)
            raise AcquireError(f"{ex.name} is up, but nothing answers on 127.0.0.1:{port}")
        rec = {
            "handle": uuid.uuid4().hex, "exit_id": ex.id, "owner": owner, "port": port,
            "temporary": temporary, "started": not gw.reused, "created": int(time.time()),
            "username": user, "password": made,
        }  # fmt: skip
        _write(rec)
        return _acquired(ex, rec)


def _up(ex: Exit, labels: dict[str, str] | None = None, expose_password: str | None = None):
    try:
        return gateway.up(ex, labels=labels, measure=False, expose_password=expose_password)
    except gateway.GatewayError as exc:
        raise AcquireError(str(exc)) from None


def relinquish(handle: str, owner: str) -> list[str]:
    """Give a handle back. Unknown or already given back: nothing to do."""
    root = paths.runtime_dir() / "acquired"
    found = list(root.glob(f"*/{handle}.json")) if root.is_dir() else []
    if not found:
        return []
    rec = json.loads(found[0].read_text())
    if rec["owner"] != owner:
        raise AcquireError(f"handle {handle[:8]} is not yours ({owner}); it is {rec['owner']}'s")
    exit_id = rec["exit_id"]
    name = paths.gateway_name(exit_id)
    with gateway.lifecycle(exit_id):
        found[0].unlink(missing_ok=True)
        if handles(exit_id):
            return [f"{exit_id[:8]}: still lent to another owner"]
        if not podman.is_running(name):
            return []
        lent_gw = podman.labels(name).get(LENT_LABEL)
        if (lent_gw or rec["started"]) and not gateway.held(exit_id):
            if not gateway._running_dependents(name):
                gateway._down(exit_id)
                return [f"{exit_id[:8]}: its gateway stopped (lending had started it)"]
            return [f"{exit_id[:8]}: kept up, someone is in it"]
        return []
