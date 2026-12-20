"""Thin wrapper over the podman CLI. Argument lists only, never shell=True."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time

from . import paths
from .models import ContainerSpec


class PodmanError(RuntimeError):
    pass


def available() -> bool:
    return shutil.which("podman") is not None


def _run(args: list[str], *, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run(  # noqa: S603
        ["podman", *args], capture_output=True, text=True, timeout=timeout, check=False
    )
    if check and proc.returncode != 0:
        raise PodmanError(f"podman {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc


def version() -> str:
    return _run(["--version"]).stdout.strip()


def ps(all_: bool = True, *, labels: dict[str, str] | None = None) -> list[dict]:
    """kiwi-proxy's containers, whichever app asked for them; `labels` narrows it."""
    args = ["ps", "--format", "json", "--filter", paths.FILTER]
    for key, val in sorted((labels or {}).items()):
        args += ["--filter", f"label={key}={val}"]
    if all_:
        args.append("--all")
    out = _run(args).stdout.strip()
    return json.loads(out) if out else []


def running_names(prefix: str) -> set[str]:
    """The running containers whose name starts with `prefix`, from one query:
    for an app that shows many of its containers at once (kiwi-fox's browsers).
    No podman here: none. podman failing: PodmanError, not an empty set."""
    if not available():
        return set()
    out = _run(["ps", "--format", "{{.Names}}", "--filter", f"name=^{prefix}"]).stdout
    return {n for n in out.split() if n.startswith(prefix)}


def exists(name: str) -> bool:
    # Listing exits must work on a machine without podman: nothing is up there.
    if not available():
        return False
    return _run(["container", "exists", name], check=False).returncode == 0


def is_running(name: str) -> bool:
    if not exists(name):
        return False
    state = _run(["inspect", name, "--format", "{{.State.Running}}"], check=False).stdout.strip()
    return state == "true"


def state(name: str) -> str:
    """running | stopped | absent, or PodmanError when podman does not answer:
    for a decision (tear down?) "not known" must not read as "not running"."""
    p = _run(["container", "exists", name], check=False)
    if p.returncode == 1:
        return "absent"
    if p.returncode != 0:
        raise PodmanError(f"podman container exists {name} failed: {p.stderr.strip()}")
    s = _run(["inspect", name, "--format", "{{.State.Running}}"], check=False)
    if s.returncode != 0:
        if _run(["container", "exists", name], check=False).returncode == 1:
            return "absent"  # it went meanwhile
        raise PodmanError(f"podman inspect {name} failed: {s.stderr.strip()}")
    return "running" if s.stdout.strip() == "true" else "stopped"


def rm(name: str, *, force: bool = True, wait: float = 5.0) -> None:
    """Remove and wait for it to actually be gone.

    `podman rm` returning is not the same as the name being free, and callers that
    immediately recreate the container hit "name is already in use".
    """
    if not exists(name):
        return
    # Stop politely first. `rm --force` SIGKILLs the container, and a hard-killed
    # Firefox leaves a stale lock in the profile directory that breaks the *next*
    # start — which looked like random "tab crashes" and made probing unrepeatable.
    if is_running(name):
        _run(["stop", "--time", "8", name], check=False, timeout=30)
    _run(["rm", *(["--force"] if force else []), name], check=False)
    deadline = time.monotonic() + wait
    while exists(name) and time.monotonic() < deadline:
        time.sleep(0.1)


_ESCAPES = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI: colours, the cursor
    r"|\x1b[PX^_\]][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"  # OSC (title, links, clipboard), DCS, …
    r"|\x1b[ -/]*[0-~]"  # the short ones
)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def plain(text: str) -> str:
    """Text from a container or a server, safe in a terminal: it sets no title,
    clipboard or link and moves no cursor. Line breaks and tabs stay; any other
    control character is shown (\\x07)."""
    text = _ESCAPES.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    return _CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def logs(name: str, tail: int = 50) -> str:
    """The last `tail` lines a container wrote — stdout and stderr in one stream, as
    `podman logs` shows them, without terminal codes (see plain). Nothing for a container that
    is gone."""
    proc = subprocess.run(  # noqa: S603
        ["podman", "logs", "--tail", str(tail), name],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        timeout=120,
        check=False,
    )
    return plain(proc.stdout) if proc.returncode == 0 else ""


def exec_(name: str, args: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess:
    return _run(["exec", name, *args], check=False, timeout=timeout)


TUN_DEVICE = "/dev/net/tun"


def spec_args(spec: ContainerSpec, *, detach: bool = True) -> list[str]:
    """Rendered separately from running it, so specs can be golden-file tested."""
    # --replace rather than a separate rm: `podman rm` can return before the
    # storage entry is released, and starting several containers in quick succession
    # then fails with "container name is already in use". Replacing is atomic.
    args = ["run", "--replace", "--name", spec.name]
    if detach:
        args.append("--detach")
    args += ["--network", spec.network]
    if spec.ip:
        args += ["--ip", spec.ip]
    if spec.restart:
        args += ["--restart", spec.restart]
    if spec.userns:
        args += ["--userns", spec.userns]
    for cap in spec.cap_drop:
        args += ["--cap-drop", cap]
    for cap in spec.cap_add:
        args += ["--cap-add", cap]
    security_opt = list(spec.security_opt)
    if TUN_DEVICE in spec.devices and not any(o.startswith("label=") for o in security_opt):
        # SELinux's container type may not open /dev/net/tun (Fedora: "avc: denied
        # { read write } … scontext=container_t tcontext=tun_tap_device_t"), with
        # NET_ADMIN or without. A container given the device is given it to use,
        # so it runs unlabelled — as the user's own stacks do; the caps it dropped,
        # no-new-privileges and the user namespace stay.
        security_opt.append("label=disable")
    for opt in security_opt:
        args += ["--security-opt", opt]
    for key, val in sorted(spec.env.items()):
        args += ["--env", f"{key}={val}"]
    for src, dst, opts in spec.volumes:
        args += ["--volume", f"{src}:{dst}:{opts}"]
    for path in spec.tmpfs:
        args += ["--tmpfs", path]
    for dev in spec.devices:
        args += ["--device", dev]
    for port in spec.publish:
        args += ["--publish", port]
    if spec.entrypoint:
        args += ["--entrypoint", spec.entrypoint]
    for name, target in spec.secrets:
        # A secret, not a bind mount: the gateway runs as container-root (a
        # subuid), so a 0600 file owned by the host user is correctly unreadable.
        args += ["--secret", f"{name},type=mount,target={target}"]
    # "app" names the application the container is for. A consumer may set it
    # (kiwi-fox labels its gateways app=kiwi-fox, which kiwi-pentesting discovers as a fallback);
    # kiwi-proxy's own filter is the kiwi-proxy.role label, not this.
    for key, val in sorted({"app": paths.APP, **spec.labels}.items()):
        args += ["--label", f"{key}={val}"]
    args.append(spec.image)
    args += spec.args
    return args


def start(spec: ContainerSpec, *, detach: bool = True) -> str:
    return _run(spec_args(spec, detach=detach), timeout=180).stdout.strip()


def wait(name: str, timeout: int | None = None) -> int:
    """Block until the container exits; returns its exit code."""
    proc = _run(["wait", name], check=False, timeout=timeout or 86400)
    try:
        return int(proc.stdout.strip())
    except ValueError:
        return -1


def secret_set(name: str, value: str) -> None:
    proc = subprocess.run(  # noqa: S603
        ["podman", "secret", "create", "--replace", name, "-"],
        input=value,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise PodmanError(f"could not store secret {name}: {proc.stderr.strip()}")


def secret_rm(name: str) -> None:
    _run(["secret", "rm", name], check=False)


def secret_names(prefix: str = "") -> list[str]:
    out = _run(["secret", "ls", "--format", "{{.Name}}"], check=False).stdout
    return sorted(n for n in out.split() if n.startswith(prefix))


def secret_value(name: str) -> str:
    """A secret's value, exactly as stored (podman 4.5 and later can show it).

    The default output is a JSON list; ``--format json`` would print the word
    "json", and a Go template adds a newline the value may not have."""
    proc = _run(["secret", "inspect", "--showsecret", name], check=False)
    if proc.returncode != 0:
        raise PodmanError(f"could not read secret {name}: {proc.stderr.strip()}")
    try:
        data = json.loads(proc.stdout)
        entry = data[0] if isinstance(data, list) else data
        return entry["SecretData"]
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise PodmanError(f"podman showed secret {name} in a shape kiwi-proxy cannot read") from exc


def secret_exists(name: str) -> bool:
    return _run(["secret", "inspect", name], check=False).returncode == 0


def orphans() -> list[str]:
    return [c["Names"][0] for c in ps() if c.get("Names")]


def labels(name: str) -> dict[str, str]:
    if not exists(name):
        return {}
    out = _run(["inspect", name, "--format", "{{json .Config.Labels}}"], check=False).stdout
    try:
        found = json.loads(out or "{}")
    except json.JSONDecodeError:
        return {}
    return found if isinstance(found, dict) else {}


def dependents(name: str) -> list[str]:
    """Containers that joined `name`'s network namespace (--network container:).

    podman refuses to replace or remove a container that others depend on, so a
    gateway being replaced has to know who is inside it: a browser, a pentest tool,
    a microsocks adapter."""
    if not exists(name):
        return []
    ident = _run(["inspect", name, "--format", "{{.Id}}"], check=False).stdout.strip()
    # A listing that failed must not read as "nobody is inside": reap and release
    # tear the gateway down on that answer. (podman under load does time out.)
    ids = _run(["ps", "--all", "--quiet", "--no-trunc"]).stdout.split()
    if not ids:
        return []
    fmt = "{{.Name}}\t{{.HostConfig.NetworkMode}}"
    proc = _run(["inspect", "--format", fmt, *ids], check=False)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise PodmanError(f"podman inspect failed: {proc.stderr.strip()}")
    out = proc.stdout  # partial output is fine: a container may have gone meanwhile
    wanted = {f"container:{name}", f"container:{ident}"} if ident else {f"container:{name}"}
    found = []
    for line in out.splitlines():
        cname, _, mode = line.partition("\t")
        if mode.strip() in wanted:
            found.append(cname.strip().lstrip("/"))
    return found


# ---------------------------------------------------------------- networks
# Local provider containers (tor, vpn, 9proxy, mysterium) need their own exit to
# the internet AND to be reachable by the gateway that forwards into them. They
# cannot share the gateway's netns — the gateway default-drops everything but one
# destination, which would strand the provider's own upstream — so they meet on a
# user-defined bridge instead, and the gateway permits exactly the provider's
# address on it.


def network_exists(name: str) -> bool:
    return _run(["network", "exists", name], check=False).returncode == 0


def network_ensure(name: str, *, subnet: str | None = None, gateway: str | None = None) -> None:
    """Idempotent `podman network create`. A rootless bridge gives attached
    containers outbound connectivity and lets them reach each other by IP.

    A fixed subnet lets kiwi-proxy assign providers deterministic static addresses,
    so a gateway's firewall pin stays valid across a provider restart and a freed
    address cannot be reused by a different container."""
    if network_exists(name):
        return
    # `--ignore` makes a concurrent create a no-op rather than an error.
    args = ["network", "create", "--ignore"]
    if subnet:
        args += ["--subnet", subnet]
    if gateway:
        args += ["--gateway", gateway]
    args.append(name)
    _run(args)


def network_rm(name: str) -> None:
    _run(["network", "rm", name], check=False)


def container_ip(name: str, network: str) -> str | None:
    """The container's IPv4 address on a specific network, or None if it is not
    running or not attached there yet. The gateway's firewall needs a literal
    address, so this is how a provider's bridge IP is resolved on the host."""
    if not is_running(name):
        return None
    fmt = '{{(index .NetworkSettings.Networks "' + network + '").IPAddress}}'
    out = _run(["inspect", name, "--format", fmt], check=False).stdout.strip()
    return out or None


def container_env(name: str, key: str) -> str | None:
    """Read one environment variable a container was started with."""
    if not exists(name):
        return None
    fmt = "{{range .Config.Env}}{{println .}}{{end}}"
    out = _run(["inspect", name, "--format", fmt], check=False).stdout
    prefix = f"{key}="
    for line in out.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :]
    return None


def image_id(image: str) -> str | None:
    """The ID an image name points at now; None when there is none."""
    proc = _run(["image", "inspect", "--format", "{{.Id}}", image], check=False)
    return proc.stdout.strip() or None if proc.returncode == 0 else None


def container_id(name: str) -> str | None:
    """The ID of a running container: tells one instance from another of the
    same name. None when it does not run or cannot be asked."""
    if not available():
        return None
    proc = _run(["inspect", "--format", "{{.Id}} {{.State.Running}}", name], check=False)
    ident, _, running = proc.stdout.strip().partition(" ")
    return ident if proc.returncode == 0 and running == "true" else None


def container_image_id(name: str) -> str | None:
    """The ID of the image a container was started from; None when unknown."""
    proc = _run(["inspect", "--format", "{{.Image}}", name], check=False)
    return proc.stdout.strip() or None if proc.returncode == 0 else None


def image_exists(image: str) -> bool:
    return _run(["image", "exists", image], check=False).returncode == 0


def commit(name: str, image: str) -> None:
    """Keep a container's filesystem as `image` — a member that must not lose its
    contents when its gateway goes. Without pausing it: someone may be working in
    it, and a frozen container hangs them for the whole commit."""
    _run(["commit", "-q", "--pause=false", name, image], timeout=900)
    if not image_exists(image):
        raise PodmanError(f"podman commit returned but {image} is not there")


def pull(image: str) -> None:
    _run(["pull", image], timeout=600)


def build(
    image: str,
    containerfile: str,
    context: str,
    *,
    labels: dict[str, str] | None = None,
    build_args: dict[str, str] | None = None,
) -> None:
    args = ["build", "-t", image, "-f", containerfile]
    for key, val in sorted((labels or {}).items()):
        args += ["--label", f"{key}={val}"]
    for key, val in sorted((build_args or {}).items()):
        args += ["--build-arg", f"{key}={val}"]
    args.append(context)
    _run(args, timeout=1800)
