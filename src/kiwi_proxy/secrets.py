"""Where passwords live. Never in JSON, logs or container env.

The Secret Service via ``secret-tool`` on a desktop. A machine with no Secret
Service — a headless node, a server reached over SSH — gets 0600 files under
``config_dir()/secrets`` instead; ``KIWI_PROXY_SECRETS=keyring|file`` forces one.

Each secret is keyed on an exit id and a kind: ``endpoint`` (the upstream's
password) or ``expose`` (the password the host listener demands).
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from . import paths

# torcontrol: a Tor Browser exit's own Tor. vpnconfig: a VPN exit's WireGuard or
# OpenVPN config, whole (it carries the keys).
KINDS = ("endpoint", "expose", "torcontrol", "vpnconfig")


def backend() -> str:
    forced = os.environ.get("KIWI_PROXY_SECRETS", "").strip().lower()
    if forced in ("keyring", "file"):
        return forced
    return "keyring" if shutil.which("secret-tool") else "file"


def usable() -> tuple[bool, str]:
    """Can the selected backend be used here, and if not, why (doctor). Asks
    nothing of the keyring itself, which could pop up an unlock prompt."""
    if backend() == "file":
        return True, ""
    if not shutil.which("secret-tool"):
        return False, "secret-tool is not installed"
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and not os.environ.get("XDG_RUNTIME_DIR"):
        return False, "no session bus here (an SSH login?)"
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        bus = Path(os.environ["XDG_RUNTIME_DIR"]) / "bus"
        if not bus.exists():
            return False, "no session bus here (an SSH login?)"
    return True, ""


def available() -> bool:
    """There is always somewhere to put a secret; this says whether it is the
    keyring (for doctor)."""
    return backend() == "keyring"


def _attrs(exit_id: str, kind: str) -> list[str]:
    return ["application", paths.APP, "exit", exit_id, "kind", kind]


def _file(exit_id: str, kind: str):
    return paths.secrets_dir() / f"{exit_id}.{kind}"


def store(exit_id: str, password: str, *, kind: str = "endpoint", label: str | None = None) -> None:
    if kind not in KINDS:
        raise ValueError(f"unknown secret kind {kind!r}")
    if backend() == "file":
        import tempfile

        path = _file(exit_id, kind)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Whole or not at all: a crash mid-write must not leave half a password.
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(password)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return
    subprocess.run(  # noqa: S603
        [
            "secret-tool",
            "store",
            "--label",
            label or f"{paths.APP} {kind} {exit_id[:12]}",
            *_attrs(exit_id, kind),
        ],
        input=password,
        text=True,
        check=True,
        capture_output=True,
    )


def lookup(exit_id: str, *, kind: str = "endpoint") -> str | None:
    if backend() == "file":
        path = _file(exit_id, kind)
        return (path.read_text() or None) if path.exists() else None
    proc = subprocess.run(  # noqa: S603
        ["secret-tool", "lookup", *_attrs(exit_id, kind)],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 and proc.stdout else None


def clear(exit_id: str, *, kind: str | None = None) -> None:
    for k in [kind] if kind else KINDS:
        _file(exit_id, k).unlink(missing_ok=True)
        if shutil.which("secret-tool"):
            subprocess.run(  # noqa: S603
                ["secret-tool", "clear", *_attrs(exit_id, k)], check=False, capture_output=True
            )
