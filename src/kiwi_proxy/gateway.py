"""Exit -> gateway: a network namespace whose only route is one upstream.

The gateway container owns the namespace. nftables in it default-drops everything
but the one permitted destination — the exit's SOCKS5, or the provider container
that produces it — so the kill switch is the absence of a route rather than
software that has to notice. Inside the namespace:

    127.0.0.1:1080   the forwarder: unauthenticated SOCKS5 for whoever joined,
                     adding the upstream's credentials on the way out
    127.0.0.2:53     dnscrypt-proxy (resolver mode): DoH through the same exit
    0.0.0.0:1081     only when the exit is exposed: the same forwarder, published
                     on the host (``--publish``), optionally password-protected

A consumer joins with ``--network container:<gateway>`` — kiwi-fox's browser, a
kiwi-pentesting tool — and has no routing table of its own. An application on the
host uses the exposed port instead. Either way every byte leaves through the exit.

This was the network half of kiwi-fox's ``core/launch.py``. kiwi-fox now calls
``up()`` with its profile's exit and joins the browser to ``Gateway.name``.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import subprocess
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import dns, endpoint, exits, paths, podman, providers, secrets, selection
from .models import ContainerSpec, Exit, ExitInfo, Expose, ProviderRecord

FORWARDER_PORT = 1080
FORWARDER = f"127.0.0.1:{FORWARDER_PORT}"
RESOLVER = dns.LISTEN_ADDR
# The host listener's port inside the namespace. Fixed: the host side of the
# mapping is the exit's own `expose.port`.
EXPOSE_PORT = 1081
READY_MARK = "ready — the namespace is sealed"


class GatewayError(RuntimeError):
    pass


@dataclass
class Gateway:
    """A running gateway, and everything a consumer needs to use it."""

    exit_id: str
    name: str  # the container; join it with --network container:<name>
    forwarder: str = FORWARDER  # SOCKS5 inside the namespace, no auth
    resolver: str | None = None  # inside the namespace, in resolver mode
    resolv_conf: str | None = None  # host file to mount at /etc/resolv.conf in a joiner
    expose: str | None = None  # host address of the published SOCKS5, when exposed
    info: ExitInfo | None = None  # the measured exit, when it was measured
    reused: bool = False  # it was already up with these settings
    notes: list[str] = field(default_factory=list)

    @property
    def network(self) -> str:
        return f"container:{self.name}"

    def as_dict(self) -> dict:
        d = asdict(self)
        d["network"] = self.network
        d["info"] = self.info.model_dump(mode="json") if self.info else None
        return d


@dataclass
class EndpointPlan:
    """How to wire the gateway to this exit's upstream."""

    ip: str  # literal address the gateway's firewall permits
    port: int  # SOCKS5 port on that address
    network: str  # "pasta" for a remote exit, the providers bridge for a local one
    info: ExitInfo | None = None  # measured exit, when the host could reach it
    notes: list[str] = field(default_factory=list)
    # What it was made for, so up(reuse=) can tell it still holds: the exit's
    # settings, when, and the provider container's instance.
    key: str = ""
    made: float = 0.0
    provider_id: str = ""


PLAN_REUSE_SECONDS = 60.0  # a plan handed to up() is trusted this long, no longer


def _plan_key(ex: Exit) -> str:
    return json.dumps([ex.id, ex.endpoint.model_dump(mode="json")], sort_keys=True)


def _provider_identity(ex: Exit) -> str:
    if not providers.manages(ex.endpoint.module):
        return ""
    name = providers.container_of(ex.endpoint.module, selection.lease_for(ex))
    return podman.container_id(name) or ""


def plan_still_good(pl: EndpointPlan | None, ex: Exit) -> bool:
    """A plan made moments ago for this exit, as it is now, and for the same
    provider container: using it spares a second provider start-up and a
    second reachability check within one launch."""
    if pl is None or not pl.key or pl.key != _plan_key(ex):
        return False
    if time.monotonic() - pl.made >= PLAN_REUSE_SECONDS:
        return False
    try:
        return pl.provider_id == _provider_identity(ex)
    except Exception:  # noqa: BLE001 - not knowing means planning again
        return False


# --------------------------------------------------------------------- prep
def _provider_auth(module: str | None) -> str:
    """The managed provider's auth mode, or 'none' for a plain/remote endpoint."""
    if not providers.manages(module):
        return "none"
    try:
        return providers.manifest_of(module).auth
    except providers.ProviderError:
        return "none"


def credentials(ex: Exit, password: str | None = None) -> tuple[str, str]:
    """What the forwarder sends upstream: the endpoint's own credentials, or — for
    an isolation provider such as Tor — a stable per-exit token, so the provider
    gives each exit its own circuit (IsolateSOCKSAuth): same exit -> same circuit
    across bring-ups, different exits -> different circuits. The token is an
    isolation key, not a secret, so deriving it from the exit id is fine; kiwi-fox's
    exits use the profile id, so the token is the one kiwi-fox always minted."""
    user = ex.endpoint.username or ""
    if password is None:
        password = secrets.lookup(ex.id, kind="endpoint")
    password = password or ""
    if not user and _provider_auth(ex.endpoint.module) == "isolation":
        user, password = f"kf-{ex.id[:16]}", ex.id
    return user, password


def write_credentials(ex: Exit, password: str | None = None) -> str:
    """Credentials reach the gateway as a podman secret, never as container env
    (`podman inspect` shows env) and never as a bind-mounted 0600 file (the
    gateway runs as container-root, a subuid, so it could not read it)."""
    name = paths.creds_secret_name(ex.id)
    user, password = credentials(ex, password)
    podman.secret_set(name, f"{user}\n{password}\n")
    return name


def write_expose_credentials(ex: Exit, password: str | None = None) -> str | None:
    """What the host listener demands, as its own podman secret. None: no auth."""
    if not ex.expose or not ex.expose.username:
        return None
    if password is None:
        password = secrets.lookup(ex.id, kind="expose")
    if not password:
        raise GatewayError(
            f"exit {ex.name!r} exposes its SOCKS5 to user {ex.expose.username!r} "
            "but no password is stored for it"
        )
    name = paths.expose_secret_name(ex.id)
    podman.secret_set(name, f"{ex.expose.username}\n{password}\n")
    return name


def blocklist_in_gateway(ex: Exit) -> str:
    """This exit's merged list, as the gateway sees it (the directory is mounted,
    not the file, so a daily update's atomic replace reaches running gateways).
    Only the path: prepare_dns makes the file."""
    return f"/blocklist/{dns.merged_name(ex.dns.blocklists)}"


def _write_if_changed(path: Path, text: str) -> Path:
    """Leave a file alone when it already says this: a reused gateway's config
    keeps its time, and nothing is written for nothing."""
    with contextlib.suppress(OSError):
        if path.read_text() == text:
            return path
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)  # mounted read-only into the gateway, as before
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path


def prepare_dns(ex: Exit) -> tuple[Path | None, Path | None]:
    """Everything DNS a gateway start needs, each made once: the merged list
    (only if a list changed), the resolver's config and the joined containers'
    resolv.conf (only if they would read differently)."""
    if ex.dns.blocklists:
        dns.merged_blocklist(ex.dns.blocklists)
    return write_resolver_config(ex), write_resolv_conf(ex)


def write_resolver_config(ex: Exit) -> Path | None:
    if ex.dns.mode != "resolver":
        return None
    cfg = dns.toml_config(
        ex.dns.services,
        blocklist=blocklist_in_gateway(ex) if ex.dns.blocklists else None,
        forwarder="127.0.0.1",
        forwarder_port=FORWARDER_PORT,
    )
    return _write_if_changed(paths.exit_runtime_dir(ex.id) / "dnscrypt-proxy.toml", cfg)


def write_resolv_conf(ex: Exit) -> Path | None:
    """A joined container has its own mount namespace, so it needs its own
    resolv.conf pointing at the gateway's resolver. Mounted rather than written,
    because --dns cannot be combined with --network container:."""
    if ex.dns.mode != "resolver":
        return None
    return _write_if_changed(
        paths.exit_runtime_dir(ex.id) / "resolv.conf",
        f"nameserver {dns.LISTEN_ADDR}\noptions edns0 trust-ad\n",
    )


# -------------------------------------------------------------------- specs
def gateway_spec(
    ex: Exit,
    endpoint_ip: str,
    *,
    endpoint_port: int | None = None,
    network: str = "pasta",
    labels: dict[str, str] | None = None,
) -> ContainerSpec:
    """The gateway container for an exit. `labels` are the consumer's own, added
    on top of kiwi-proxy's (kiwi-fox sets app=kiwi-fox and kiwi-fox.profile)."""
    rt = paths.exit_runtime_dir(ex.id)
    secret = paths.creds_secret_name(ex.id)
    target = f"/run/secrets/{secret}"
    volumes: list[tuple[str, str, str]] = []
    # A tunnel exit (a VPN): the gateway joins the tunnel's namespace and its
    # forwarder connects targets itself; the tunnel's firewall is the kill switch.
    tunnel = network.startswith("container:")
    upstream = (
        {"KF_UPSTREAM": "direct"}
        if tunnel
        # A Direct exit: the same forwarder mode, in the gateway's own namespace
        # (pasta: this machine's connection), which has no firewall to keep.
        else {"KF_UPSTREAM": "direct", "KF_OPEN": "1"}
        if ex.endpoint.direct
        else {
            "KF_ENDPOINT_IP": endpoint_ip,
            "KF_ENDPOINT_PORT": str(endpoint_port or ex.endpoint.port),
        }
    )
    env = {
        **upstream,
        "KF_FORWARDER_PORT": str(FORWARDER_PORT),
        "KF_DNS_MODE": ex.dns.mode,
        "KF_CREDS_FILE": target,
        # In resolver mode the forwarder resolves a CONNECT-by-name itself, via
        # this resolver, and connects the upstream by IPv4: one address family
        # for everything behind the exit (a SOCKS upstream given a name may pick
        # AAAA). Remote-DNS exits (Tor) pass names through.
        **({"KF_RESOLVER": RESOLVER} if ex.dns.mode == "resolver" else {}),
    }
    # Only set when it differs, so an inject gateway's env is what it always was.
    if ex.socks_auth != "inject":
        env["KF_SOCKS_AUTH"] = ex.socks_auth
    secrets_: list[tuple[str, str]] = [(secret, target)]
    if network == paths.PROVIDERS_NETWORK and selection.wants_control(ex):
        # Tor Browser's control port: the exit's own Tor, behind the forwarder's filter
        ctl = paths.control_secret_name(ex.id)
        env["KF_CONTROL_IP"] = endpoint_ip
        env["KF_CONTROL_PORT"] = str(selection.CONTROL_PORT)
        env["KF_CONTROL_PASSWORD_FILE"] = f"/run/secrets/{ctl}"
        secrets_.append((ctl, f"/run/secrets/{ctl}"))
    publish: list[str] = []
    if ex.dns.mode == "resolver":
        # ",z" relabels for SELinux: without it an enforcing host denies the
        # container read access to anything under $HOME.
        volumes.append((str(rt / "dnscrypt-proxy.toml"), "/run/kf/dnscrypt-proxy.toml", "ro,z"))
    if ex.dns.blocklists:
        # The list reaches the forwarder in both DNS modes: a client that hands it
        # names — socks5h on the host port, and every browser in remote mode,
        # Tor Browser included — is refused there, resolver or not. In resolver
        # mode the resolver refuses the same names first.
        volumes.append((str(paths.blocklists_dir()), "/blocklist", "ro,z"))
        env["KF_BLOCKLIST"] = blocklist_in_gateway(ex)
    all_labels = {
        paths.ROLE_LABEL: "gateway",
        paths.EXIT_LABEL: ex.id,
    }
    if ex.endpoint.module and providers.manages(ex.endpoint.module):
        all_labels[paths.MODULE_LABEL] = ex.endpoint.module
        if lease := selection.lease_for(ex):
            all_labels[paths.LEASE_LABEL] = lease
    if ex.expose:
        env["KF_EXPOSE_PORT"] = str(EXPOSE_PORT)
        # A VPN exit's namespace is its tunnel's: podman publishes the port there
        # (the module does, see expose_publish), never on a container that joined.
        if not tunnel:
            publish.append(expose_publish(ex))
        all_labels[paths.EXPOSE_LABEL] = ex.expose.address
        if ex.expose.username:
            esecret = paths.expose_secret_name(ex.id)
            etarget = f"/run/secrets/{esecret}"
            secrets_.append((esecret, etarget))
            env["KF_EXPOSE_CREDS_FILE"] = etarget
    all_labels.update(labels or {})
    return ContainerSpec(
        name=paths.gateway_name(ex.id),
        image=paths.GATEWAY_IMAGE,
        # A plain/remote endpoint keeps pasta — it is a public address the gateway
        # reaches directly. A managed local provider lives on the shared providers
        # bridge, so the gateway joins that bridge to reach exactly its SOCKS5.
        network=network,
        env=env,
        volumes=volumes,
        secrets=secrets_,
        publish=publish,
        cap_drop=["all"],
        # NET_ADMIN to build the ruleset, NET_BIND_SERVICE because the resolver
        # listens on 53 and dropping all caps denies that even to container-root.
        # NET_RAW is deliberately NOT granted: nftables, dnscrypt-proxy and the
        # forwarder use no raw sockets, and on the shared providers bridge it would
        # let a compromised gateway or joiner ARP-spoof sibling containers.
        cap_add=["NET_ADMIN", "NET_BIND_SERVICE"],
        security_opt=["no-new-privileges"],
        userns=None,  # needs container-root to configure its own netns
        labels=all_labels,
    )


def expose_publish(ex: Exit) -> str:
    """The podman --publish for an exit's host SOCKS5 port (the gateway's, or on a
    VPN exit its tunnel's, whose namespace the gateway shares)."""
    bind = f"[{ex.expose.bind}]" if ":" in ex.expose.bind else ex.expose.bind
    return f"{bind}:{ex.expose.port}:{EXPOSE_PORT}/tcp"


def config_hash(spec: ContainerSpec, resolver_cfg: Path | None) -> str:
    """What a gateway was started with, so a second consumer asking for the same
    exit can tell whether the running one is it. Labels are left out: they say who
    asked (kiwi-fox labels its gateways, `kiwi-proxy up` does not), not how the
    namespace is built."""
    digest = hashlib.sha256()
    probe = spec.model_copy(deep=True)
    probe.labels = {}
    digest.update("\0".join(podman.spec_args(probe)).encode())
    if resolver_cfg and resolver_cfg.exists():
        digest.update(resolver_cfg.read_bytes())
    return digest.hexdigest()[:16]


# ------------------------------------------------------------------- planning
def tunnel_of(ex: Exit) -> str | None:
    """The provider container a tunnel exit's gateway joins (a VPN: gluetun, one
    per exit), or None for an exit whose gateway connects to a SOCKS5."""
    module = ex.endpoint.module
    if not providers.manages(module):
        return None
    try:
        _prov, manifest = providers.load(module)
    except providers.ProviderError:
        return None
    if manifest.joins != "tunnel":
        return None
    return providers.container_of(module, selection.lease_for(ex))


def holder_of(ex: Exit) -> str | None:
    """The container that owns a tunnel exit's namespace (kiwi-proxy 0.31+),
    which the tunnel and the gateway join; None for other exits."""
    if tunnel_of(ex) is None:
        return None
    module = ex.endpoint.module
    try:
        prov, manifest = providers.load(module)
    except providers.ProviderError:
        return None
    return providers.context_for(module, manifest).holder_name(selection.lease_for(ex))


def is_tunnel(ex: Exit) -> bool:
    """Does this exit's namespace route through a tunnel (TCP and UDP), so a member
    needs no SOCKS5 to reach anything? Kiwi Custodia leaves its tun2socks out then."""
    return ex.endpoint.direct or tunnel_of(ex) is not None


def _options(method, ex: Exit) -> dict:
    """The exit's own options (9proxy: state, city, …), for a module method that
    takes them."""
    import inspect

    try:
        takes = "options" in inspect.signature(method).parameters
    except (TypeError, ValueError):
        takes = False
    return {"options": dict(ex.endpoint.options)} if takes else {}


LENT_LABEL = "kiwi-proxy.lent"  # the gateway runs with a port lent for a session (acquire)


def with_lent_port(ex: Exit) -> Exit:
    """The exit with the host port its running gateway was lent for a session, when
    it has none of its own: what its tunnel was, and has to be again, started with."""
    if ex.expose:
        return ex
    labels = podman.labels(paths.gateway_name(ex.id))
    bind, _, port = labels.get(paths.EXPOSE_LABEL, "").rpartition(":")
    if not labels.get(LENT_LABEL) or not port.isdigit():
        return ex
    return ex.model_copy(update={"expose": Expose(bind=bind, port=int(port))})


def _provider_up(prov, ctx, ex: Exit):
    with exits.with_port(ex):
        return _start_provider(prov, ctx, ex)


def _start_provider(prov, ctx, ex: Exit):
    """Bring an exit's provider up: with its selection (only, never) for a module
    that takes one, in a container of its own for that selection."""
    sel = selection.for_exit(ex)
    if sel is None:
        # A module that keys its own containers (Mysterium: wallet and node) is
        # handed that key as the lease, so up, down and heal name the same one.
        lease = (
            selection.lease_for(ex)
            if providers.keys_leases(ex.endpoint.module)
            else ex.endpoint.lease
        )
        return prov.up(ctx, lease=lease, country=ex.endpoint.country, **_options(prov.up, ex))
    if problems := sel.problems():
        raise providers.ProviderError(f"{ex.name}: " + "; ".join(problems))
    return prov.up(ctx, lease=selection.lease_for(ex), country=ex.endpoint.country, selection=sel)


def ensure_provider(ex: Exit) -> EndpointPlan:
    """Bring up a managed provider (idempotent) and return its live SOCKS5 address
    on the providers bridge. The provider's own exit is measured later, through the
    gateway, because the host is not on that rootless bridge."""
    module = ex.endpoint.module
    prov, manifest = providers.load(module)
    ctx = providers.context_for(module, manifest)
    try:
        # Replay both the lease and the country stored on the exit, so an exit
        # selected by country at creation is reproduced after a provider teardown
        # (not silently reset to the provider's default, which would contradict
        # whatever a consumer froze for it).
        live = _provider_up(prov, ctx, ex)
    except providers.ProviderError as exc:
        raise GatewayError(f"provider {module!r} could not start: {exc}") from exc
    lease = f" (lease {ex.endpoint.lease})" if ex.endpoint.lease else ""
    if chosen := selection.summary(ex.endpoint):
        lease += f" ({chosen})"
    if manifest.joins == "tunnel":
        name = providers.container_of(module, selection.lease_for(ex))
        notes = [f"provider {module}: tunnel up in {name}{lease}"]
        if note := podman.labels(name).get(paths.NOTE_LABEL):
            notes.append(f"tunnel: {note}")
        # The gateway joins the namespace's holder, not the tunnel: a tunnel that
        # dies is started again into it, and the gateway stays.
        owner = ctx.holder_name(selection.lease_for(ex))
        if not podman.exists(owner):
            owner = name  # a module from before holders
        return EndpointPlan(
            ip="",
            port=0,
            network=f"container:{owner}",
            info=None,
            notes=notes,
        )
    return EndpointPlan(
        ip=live.host,
        port=live.port,
        network=paths.PROVIDERS_NETWORK,
        info=None,
        notes=[f"provider {module} up at {live.host}:{live.port}{lease}"],
    )


def plan(ex: Exit, password: str | None = None, *, measure: bool = True) -> EndpointPlan:
    """Decide the gateway's upstream and, for a remote exit, measure it; see
    _plan. The plan carries what it was made for (plan_still_good)."""
    pl = _plan(ex, password, measure=measure)
    pl.key, pl.made = _plan_key(ex), time.monotonic()
    with contextlib.suppress(Exception):
        pl.provider_id = _provider_identity(ex)
    return pl


def _plan(ex: Exit, password: str | None = None, *, measure: bool = True) -> EndpointPlan:
    """Decide the gateway's upstream and, for a remote exit, measure it.

    A managed local provider is brought up on the providers bridge; a plain exit is
    resolved to a literal address on the host and probed so a region is known
    before anything uses it."""
    if providers.manages(ex.endpoint.module):
        return ensure_provider(ex)
    if ex.endpoint.direct:
        # Nothing to reach or resolve: the gateway's own namespace is the way out.
        return EndpointPlan("", 0, "pasta", None, ["direct: this machine's own connection"])

    try:
        endpoint.reachable(ex.endpoint)
    except endpoint.EndpointError as exc:
        raise GatewayError(f"{ex.name}: {exc}") from exc
    notes: list[str] = []
    endpoint_ip = endpoint.resolve(ex.endpoint.host)
    if endpoint_ip != ex.endpoint.host:
        notes.append(f"resolved {ex.endpoint.host} -> {endpoint_ip}")
    if not measure:
        return EndpointPlan(endpoint_ip, ex.endpoint.port, "pasta", None, notes)
    if password is None:
        password = secrets.lookup(ex.id, kind="endpoint")
    try:
        info = endpoint.preflight(ex.endpoint, password)
    except Exception as exc:  # noqa: BLE001 - never block a bring-up on this
        notes.append(f"pre-flight could not reach the exit: {exc}")
        return EndpointPlan(endpoint_ip, ex.endpoint.port, "pasta", None, notes)
    if ex.endpoint.module:
        exits.record_provider(
            ProviderRecord(
                module=ex.endpoint.module,
                lease=ex.endpoint.lease or ex.endpoint.label,
                ip=info.ip,
                country=info.country,
                city=info.city,
                asn=info.asn,
                verified_at=dt.datetime.now(dt.UTC),
            )
        )
    return EndpointPlan(endpoint_ip, ex.endpoint.port, "pasta", info, notes)


# ------------------------------------------------------------------- lifecycle
def _held_path(exit_id: str) -> Path:
    return paths.holds_dir() / exit_id


def hold(exit_id: str) -> None:
    """Keep this exit up until someone downs it on purpose: a consumer finishing
    with it (`release`) leaves it alone."""
    paths.holds_dir().mkdir(parents=True, exist_ok=True)
    _held_path(exit_id).touch()


def unhold(exit_id: str) -> None:
    _held_path(exit_id).unlink(missing_ok=True)


def held(exit_id: str) -> bool:
    """Kept up on purpose: `kiwi-proxy up`, or a port lent out (acquire)."""
    if _held_path(exit_id).exists():
        return True
    from . import acquire

    return acquire.lent(exit_id)


def is_up(exit_id: str) -> bool:
    return podman.is_running(paths.gateway_name(exit_id))


def up_ids() -> set[str]:
    """The exits whose gateway runs, from one podman query: what `list` shows
    for many exits at once. Only containers that carry a gateway's labels and
    its name count. No podman here: nothing is up. podman failing: PodmanError,
    which is not the same as nothing running."""
    if not podman.available():
        return set()
    out = set()
    for c in podman.ps(labels={paths.ROLE_LABEL: "gateway"}):
        exit_id = (c.get("Labels") or {}).get(paths.EXIT_LABEL)
        names = c.get("Names") or []
        if exit_id and paths.gateway_name(exit_id) in names and c.get("State") == "running":
            out.add(exit_id)
    return out


# ----------------------------------------------------------------- readiness
# The gateway writes how far its start got to this file, one key=value a line:
# policy (default-drop | tunnel | open), listener, dns (up | failed | remote),
# ready. Read with podman exec: it is this container's own and does not rotate
# away as a log does.
READY_FILE = "/tmp/kf-ready"
READY_TIMEOUT = 60.0  # one deadline for the required steps (the resolver alone waits 30 s)
# A member may be between `up` and joining: reap leaves a gateway this young alone.
REAP_GRACE = 120.0
STARTED_LABEL = "kiwi-proxy.started"
BASE_LABEL = "kiwi-proxy.config-base"  # the config hash without a host port
READINESS_UNKNOWN = (
    "its readiness could not be read (an older gateway image, or podman busy); it is "
    "used as it is, and the next start checks it"
)


@dataclass(frozen=True)
class Readiness:
    """ready | starting | failed | stopped | unknown. `unknown` is not "failed":
    nothing is torn down on it."""

    state: str
    policy: str | None = None
    dns: str | None = None
    why: str = ""


def readiness(name: str) -> Readiness:
    try:
        st = podman.state(name)
    except podman.PodmanError as exc:
        return Readiness("unknown", why=str(exc))
    if st != "running":
        return Readiness("stopped", why=f"the gateway is {st}")
    proc = podman.exec_(name, ["cat", READY_FILE], timeout=20)
    if proc.returncode != 0:
        # A gateway from an image before the file: its log line, as before.
        if READY_MARK in podman.logs(name, tail=200):
            return Readiness("ready", why="an older gateway image")
        return Readiness("unknown", why="no readiness file and no ready line")
    kv = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    policy, dns_state = kv.get("policy"), kv.get("dns")
    if dns_state == "failed":
        return Readiness(
            "failed", policy, dns_state, "its resolver did not answer: names do not resolve"
        )
    if kv.get("ready") == "1":
        return Readiness("ready", policy, dns_state)
    return Readiness("starting", policy, dns_state)


def wait_until_ready(name: str, timeout: float = READY_TIMEOUT) -> Readiness:
    """Until the gateway is ready, has failed or stopped, or the deadline: one
    deadline for every required step."""
    deadline = time.monotonic() + timeout
    while True:
        r = readiness(name)
        if r.state in ("ready", "failed", "stopped") or time.monotonic() >= deadline:
            return r
        time.sleep(0.2)


def wait_ready(name: str, timeout: float = 30.0) -> bool:
    """Is the gateway ready within `timeout`? (Kept for callers of before 0.30.)"""
    return wait_until_ready(name, timeout).state == "ready"


# ------------------------------------------------------------------- one at a time
_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()
_HELD: dict[str, tuple[int, object]] = {}
LOCK_WAIT = 180.0


@contextlib.contextmanager
def lifecycle(exit_id: str):
    """One start, stop, release, reap or heal of an exit at a time — across
    processes (a lock file) and threads (an RLock); reentrant within a call, so
    up() may call down(). A consumer that must join before reap looks may hold
    it across up() and joining."""
    with _LOCKS_GUARD:
        lock = _LOCKS.setdefault(exit_id, threading.RLock())
    with lock:
        depth, fh = _HELD.get(exit_id, (0, None))
        if depth == 0:
            lock_dir = paths.runtime_dir() / "locks"
            lock_dir.mkdir(parents=True, exist_ok=True)
            fh = open(lock_dir / f"{exit_id}.lock", "w")  # noqa: SIM115 - held across the yield
            deadline = time.monotonic() + LOCK_WAIT
            while True:
                try:
                    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        fh.close()
                        raise GatewayError(
                            "another start or stop of this exit is still running; try again"
                        ) from None
                    time.sleep(0.1)
        _HELD[exit_id] = (depth + 1, fh)
        try:
            yield
        finally:
            depth, fh = _HELD[exit_id]
            if depth == 1:
                fcntl.flock(fh, fcntl.LOCK_UN)
                fh.close()
                del _HELD[exit_id]
            else:
                _HELD[exit_id] = (depth - 1, fh)


# --------------------------------------------------------------------- modes
MODES = {
    "sealed": "sealed: only its upstream is reachable",
    "tunnel": "the VPN tunnel's own firewall: only the tunnel",
    "direct": "direct: this machine's own connection, not sealed",
}


def mode(ex: Exit) -> str:
    """sealed | tunnel | direct. (is_tunnel() stays true for both of the last two:
    Kiwi Custodia leaves its tun2socks out for either.)"""
    if ex.endpoint.direct:
        return "direct"
    return "tunnel" if tunnel_of(ex) else "sealed"


def _running_dependents(name: str, ignore: tuple[str, ...] = ()) -> list[str]:
    """Who is inside a gateway and running. A state podman does not answer raises
    (PodmanError): an unknown member must not read as "nobody", which tears down."""
    return [d for d in podman.dependents(name) if d not in ignore and podman.state(d) == "running"]


def kept_as(member: str) -> str | None:
    """The image a member asked to be committed to before it is removed, or None."""
    return podman.labels(member).get(paths.SNAPSHOT_LABEL) or None


def _remove_member(name: str) -> None:
    """Remove a container that joined a gateway. One that asked to be kept
    (`kiwi-proxy.snapshot=<image>` — a Kiwi Custodia box) is committed to that
    image first and stays put when that fails: a lost route is recoverable, what
    someone installed in it is not."""
    image = kept_as(name)
    if image:
        try:
            podman.commit(name, image)
        except podman.PodmanError as exc:
            raise GatewayError(
                f"{name} asked to be kept as {image} before it is removed, and that "
                f"failed ({exc}); it was left in place"
            ) from exc
    podman.rm(name)


IMAGE_PENDING = (
    "this gateway runs on an older gateway image; it takes the current one when the "
    "exit next starts (kiwi-proxy down, then up)"
)


def image_pending(name: str) -> bool:
    """A running gateway whose image is not the current one: the image was rebuilt
    since it started, or an update brought newer sources than the image has. It is
    told, never acted on: a restart removes everyone who joined the gateway. Not
    knowing (podman did not answer) is not a pending update."""
    from . import setup

    if not podman.is_running(name):
        return False
    started = podman.container_image_id(name)
    if not started:
        return False
    if setup.image_state(paths.GATEWAY_IMAGE, "gateway") == "stale":
        return True
    now = podman.image_id(paths.GATEWAY_IMAGE)
    return bool(now) and now != started


def _ensure_current_gateway_image() -> None:
    """Rebuild the gateway image when kiwi-proxy was updated since it was built
    (its forwarder, its firewall): a gateway from an older image would lack what
    this version starts it with. A rebuild that fails stops the start."""
    from . import setup

    if setup.image_state(paths.GATEWAY_IMAGE, "gateway") == "current":
        return
    try:
        setup.build_images()
    except Exception as exc:  # noqa: BLE001 - a build, a network
        raise GatewayError(
            f"the gateway image is older than kiwi-proxy and could not be rebuilt ({exc}); "
            "`kiwi-proxy setup`"
        ) from exc
    if setup.image_state(paths.GATEWAY_IMAGE, "gateway") != "current":
        raise GatewayError("the gateway image could not be rebuilt; `kiwi-proxy setup`")


def up(
    ex: Exit,
    *,
    password: str | None = None,
    expose_password: str | None = None,
    labels: dict[str, str] | None = None,
    replace: bool = False,
    keep: bool = False,
    measure: bool = True,
    reuse: EndpointPlan | None = None,
) -> Gateway:
    """Bring the exit's gateway up, ready, or raise GatewayError. One at a time per
    exit (lifecycle); see _up. `reuse`: a plan the caller made moments ago
    (plan()), used when plan_still_good says it holds."""
    with lifecycle(ex.id):
        return _up(
            ex,
            password=password,
            expose_password=expose_password,
            labels=labels,
            replace=replace,
            keep=keep,
            measure=measure,
            reuse=reuse,
        )


def _up(
    ex: Exit,
    *,
    password: str | None = None,
    expose_password: str | None = None,
    labels: dict[str, str] | None = None,
    replace: bool = False,
    keep: bool = False,
    measure: bool = True,
    reuse: EndpointPlan | None = None,
) -> Gateway:
    """Bring the exit's gateway up, or hand back the one already running.

    Idempotent: a gateway running with the same settings is reused, so a browser
    and a pentest tool on one identity share one namespace and one exit. One
    running with *different* settings is replaced only when nothing is using it, or
    when `replace` says to — replacing removes whoever joined it, because podman
    cannot swap a namespace out from under its members. `replace` also restarts a
    gateway whose settings match, which is how a changed password takes effect.

    `password` / `expose_password` let a consumer that keeps its own secrets (kiwi-fox,
    in its keyring) hand them over; otherwise kiwi-proxy's secret store is asked.
    `keep` marks the exit held (see `hold`).
    """
    if not podman.available():
        raise GatewayError("podman not found")
    notes: list[str] = []
    tex = ex  # what the tunnel of a VPN exit is started with
    if ex.endpoint.direct and ex.dns.mode != "resolver":
        raise GatewayError(f"exit {ex.name!r}: a direct exit resolves names itself (DNS: resolver)")
    if tunnel := tunnel_of(ex):
        if ex.dns.mode != "resolver":
            raise GatewayError(
                f"exit {ex.name!r}: a VPN exit resolves names itself (DNS: resolver)"
            )
        if not replace:
            # Up with a port lent for a session, and asked for without one: the same
            # tunnel, not one with other settings.
            tex = with_lent_port(ex)
        wanted = tex.expose.address if tex.expose else ""
        holder = holder_of(ex)
        owner = holder if holder and podman.exists(holder) else tunnel  # who publishes the port
        if podman.is_running(owner) and podman.labels(owner).get(paths.EXPOSE_LABEL, "") != wanted:
            # The host port is published on the tunnel, which only a new tunnel
            # changes: start the exit over — not under anyone's feet.
            users = _running_dependents(paths.gateway_name(ex.id))
            if (users or held(ex.id)) and not replace:
                who = ", ".join(users) if users else "kept up with `kiwi-proxy up`"
                raise GatewayError(
                    f"exit {ex.name!r}: its host port changed, which needs a new tunnel, and "
                    f"it is in use ({who}); down it first, or replace it"
                )
            down(ex.id)
            notes.append("the VPN tunnel was started again for the host SOCKS5 port")
        elif podman.exists(paths.gateway_name(ex.id)) and not podman.is_running(owner):
            # The namespace's owner is gone (the tunnel, for an exit started before
            # 0.31; else its holder): the gateway and its members have no route. A
            # new namespace means starting over. A holder still up with its tunnel
            # dead is not that: the start below brings the tunnel back into it.
            down(ex.id)
            notes.append("the VPN tunnel had ended; its gateway was taken down first")
    module = ex.endpoint.module
    provider_was_up = True
    if providers.manages(module):
        with contextlib.suppress(Exception):
            provider_was_up = providers.lease_alive(module, selection.lease_for(ex))
    pl = (
        reuse
        if reuse is not None and plan_still_good(reuse, ex)
        else plan(tex, password, measure=measure)
    )
    notes += pl.notes
    resolver_cfg, resolv = prepare_dns(ex)
    spec = gateway_spec(ex, pl.ip, endpoint_port=pl.port, network=pl.network, labels=labels)
    spec.labels[paths.CONFIG_LABEL] = config_hash(spec, resolver_cfg)
    # The same without a host port: a gateway running with a port lent for a
    # session (acquire) is still this one for a consumer that asks without it.
    base = gateway_spec(
        ex.model_copy(update={"expose": None}), pl.ip, endpoint_port=pl.port, network=pl.network
    )
    spec.labels[BASE_LABEL] = config_hash(base, resolver_cfg)

    def result(reused: bool, info: ExitInfo | None) -> Gateway:
        if keep:
            hold(ex.id)
        return Gateway(
            exit_id=ex.id,
            name=spec.name,
            resolver=RESOLVER if ex.dns.mode == "resolver" else None,
            resolv_conf=str(resolv) if resolv else None,
            expose=ex.expose.address if ex.expose else None,
            info=info,
            reused=reused,
            notes=notes,
        )

    if podman.is_running(spec.name):
        running_labels = podman.labels(spec.name)
        current = running_labels.get(paths.CONFIG_LABEL)
        same = current == spec.labels[paths.CONFIG_LABEL] or (
            running_labels.get(LENT_LABEL)
            and running_labels.get(BASE_LABEL) == spec.labels[BASE_LABEL]
        )
        if same and not replace:
            r = readiness(spec.name)
            if r.state == "starting":
                r = wait_until_ready(spec.name)
            if r.state in ("ready", "unknown"):
                if r.state == "unknown":
                    notes.append(READINESS_UNKNOWN)
                if image_pending(spec.name):
                    notes.append(IMAGE_PENDING)
                return result(True, pl.info)
            # Running with these settings, but not working: start it over when
            # nobody is in it, else say so.
            users = _running_dependents(spec.name)
            if users or held(ex.id):
                who = ", ".join(users) if users else "kept up with `kiwi-proxy up`"
                raise GatewayError(
                    f"exit {ex.name!r}: its gateway is not working "
                    f"({r.why or r.state}) and in use ({who}); down it, or replace it"
                )
            notes.append(f"started over a gateway that was not working ({r.why or r.state})")
        users = _running_dependents(spec.name)
        if (users or held(ex.id)) and not replace:
            who = ", ".join(users) if users else "kept up with `kiwi-proxy up`"
            raise GatewayError(
                f"exit {ex.name!r} is up with other settings and in use ({who}); "
                "down it first, or replace it"
            )
        notes.append("replaced a gateway that was running with other settings")

    if ex.socks_auth == "passthrough" and not credentials(ex, password)[0]:
        # The forwarder refuses to start without a token to put in front of the
        # client's credentials; say why here instead of in its log.
        raise GatewayError(
            f"exit {ex.name!r}: passthrough needs an isolation provider (tor) or a "
            "username on the endpoint"
        )
    write_credentials(ex, password)
    write_expose_credentials(ex, expose_password)
    if pl.network == paths.PROVIDERS_NETWORK and selection.wants_control(ex):
        podman.secret_set(paths.control_secret_name(ex.id), selection.for_exit(ex).control_password)
    _ensure_current_gateway_image()
    # Whoever joined the old namespace makes the gateway a dependent container:
    # podman refuses to replace it while they exist ("has dependent containers
    # which must be removed before it"). They have no route without it anyway.
    for dep in podman.dependents(spec.name):
        _remove_member(dep)
    spec.labels[STARTED_LABEL] = str(int(time.time()))  # not part of the config hash
    podman.start(spec)
    if not podman.is_running(spec.name):
        raise GatewayError(f"gateway failed to start:\n{podman.logs(spec.name)}")
    r = wait_until_ready(spec.name)
    if r.state != "ready":
        # Not ready: no consumer joins it. What this start made goes again — the
        # gateway, and the provider if this start started it — nothing else.
        logs = podman.logs(spec.name) if r.state == "stopped" else ""
        podman.rm(spec.name)
        if not provider_was_up:
            _release_provider(module, selection.lease_for(ex), exclude=spec.name)
        if r.state == "stopped":
            raise GatewayError(f"gateway exited during start:\n{logs}")
        if r.state == "failed":
            raise GatewayError(f"exit {ex.name!r}: {r.why}; the gateway was not kept")
        if r.state == "unknown":
            raise GatewayError(f"exit {ex.name!r}: could not tell whether it got ready ({r.why})")
        got = ", ".join(f"{k}={v}" for k, v in (("policy", r.policy), ("dns", r.dns)) if v)
        raise GatewayError(
            f"exit {ex.name!r}: the gateway did not get ready in {READY_TIMEOUT:.0f}s"
            + (f" (it got to {got})" if got else "")
        )
    info = pl.info
    if info is None and measure:
        try:
            info = measure_exit(spec.name)
        except GatewayError as exc:
            notes.append(f"could not measure the exit through the gateway: {exc}")
    if info and exits.exists(ex.id):
        exits.record_exit(ex, info)
    return result(False, info)


def _release_provider(module: str | None, lease: str | None, *, exclude: str) -> None:
    """Stop a managed provider once no running gateway still uses it. A provider
    container is shared across every exit — from every consumer — on the same
    module+lease, so it must not be torn down while another is still using it."""
    if not providers.manages(module):
        return
    for c in podman.ps(all_=False, labels={paths.ROLE_LABEL: "gateway"}):
        lab = c.get("Labels") or {}
        name = (c.get("Names") or [""])[0]
        if (
            name != exclude
            and lab.get(paths.MODULE_LABEL) == module
            and lab.get(paths.LEASE_LABEL) == (lease or None)
        ):
            return
    with contextlib.suppress(providers.ProviderError):
        prov, manifest = providers.load(module)
        ctx = providers.context_for(module, manifest)
        prov.down(ctx, lease=lease)


def down(exit_id: str) -> None:
    """Tear the gateway down, whoever is using it: joined containers go first (they
    have no route without it), then the gateway, its secrets, and the provider if
    no other gateway still exits through it."""
    with lifecycle(exit_id):
        _down(exit_id)


def _down(exit_id: str) -> None:
    unhold(exit_id)
    if not podman.available():
        return
    name = paths.gateway_name(exit_id)
    lab = podman.labels(name)
    for dep in podman.dependents(name):
        _remove_member(dep)
    podman.rm(name)
    podman.secret_rm(paths.creds_secret_name(exit_id))
    podman.secret_rm(paths.control_secret_name(exit_id))
    podman.secret_rm(paths.expose_secret_name(exit_id))
    module, lease = lab.get(paths.MODULE_LABEL), lab.get(paths.LEASE_LABEL)
    if not module and exits.exists(exit_id):
        # No gateway to read the labels from — it never came up, the provider
        # may have — so the exit says which provider to let go of.
        ex = exits.load(exit_id)
        if providers.manages(ex.endpoint.module):
            module, lease = ex.endpoint.module, selection.lease_for(ex)
    if module:
        _release_provider(module, lease, exclude=name)


def release(exit_id: str, *, ignore: tuple[str, ...] = ()) -> bool:
    """A consumer is done with this exit. Tear the gateway down unless someone else
    still uses it — another running container joined to it (other than `ignore`),
    or a hold. Returns True when it was torn down.

    This is what kiwi-fox calls when a browser window closes: a pentest tool on the
    same identity, or a `kiwi-proxy up` of it, keeps the exit alive."""
    name = paths.gateway_name(exit_id)
    with lifecycle(exit_id):
        if held(exit_id) or _running_dependents(name, ignore):
            return False
        _down(exit_id)
        return True


# ------------------------------------------------------------------- measuring
def probe(ex) -> ExitInfo:
    """What the world sees through an exit, measured now: through its gateway if
    up, else through one brought up for the probe and taken down again. Recorded
    on the exit either way. This is what "Check the exit" does for an exit that is
    not running, so an exit need not be up to learn where it leaves."""
    name = paths.gateway_name(ex.id)
    if podman.is_running(name):
        info = measure_exit(name)
        exits.record_exit(ex, info)
        return info
    gw = up(ex, measure=True)
    try:
        if gw.info is None:
            info = measure_exit(gw.name)
            exits.record_exit(ex, info)
            return info
        return gw.info
    finally:
        down(ex.id)


def renews(ex) -> bool:
    """Can this exit get a new IP on request (a 9proxy exit)?"""
    module = ex.endpoint.module
    if not providers.manages(module):
        return False
    try:
        return callable(getattr(providers.get_provider(module), "renew", None))
    except providers.ProviderError:
        return False


def renew(ex) -> tuple[list[str], ExitInfo | None]:
    """A new IP for the exit, from its module (9proxy: one from the balance), then
    measured through the gateway when it is up. Returns the module's lines."""
    if not renews(ex):
        raise GatewayError(f"exit {ex.name!r}: its module gives no new IPs on request")
    module = ex.endpoint.module
    prov, manifest = providers.load(module)
    ctx = providers.context_for(module, manifest)
    try:
        lines = list(
            prov.renew(
                ctx,
                lease=_provider_lease(ex),
                country=ex.endpoint.country,
                **_options(prov.renew, ex),
            )
        )
    except providers.ProviderError as exc:
        raise GatewayError(str(exc)) from exc
    info = None
    name = paths.gateway_name(ex.id)
    if podman.is_running(name):
        with contextlib.suppress(GatewayError):
            info = measure_exit(name)
            exits.record_exit(ex, info)
    return lines, info


def _provider_lease(ex) -> str | None:
    """The lease of the provider container behind an exit: what its running
    gateway was started with (a changed selection or Eyes preference only applies
    at the next start), else what the exit asks for now."""
    name = paths.gateway_name(ex.id)
    if podman.exists(name):
        lab = podman.labels(name)
        if lab.get(paths.MODULE_LABEL) == ex.endpoint.module:
            return lab.get(paths.LEASE_LABEL) or None
    return selection.lease_for(ex)


def provider_alive(ex) -> bool | None:
    """For a module exit whose gateway is up: is its provider container running?
    None for a plain endpoint (nothing to ask). A Mysterium node that gave up
    leaves a gateway that refuses everything — this is how a row can say so."""
    module = ex.endpoint.module
    if not providers.manages(module):
        return None
    return providers.lease_alive(module, _provider_lease(ex))


def provider_note(ex) -> tuple[str, str] | None:
    """What an exit's module says about its running provider container — a VPN
    tunnel whose MTU was fitted to the path — as (a few words, the why), or None."""
    module = ex.endpoint.module
    if not providers.manages(module) or not podman.available():
        return None
    try:
        name = providers.container_of(module, _provider_lease(ex))
    except providers.ProviderError:
        return None
    if not podman.is_running(name):
        return None
    lab = podman.labels(name)
    note = lab.get(paths.NOTE_LABEL)
    return (note, lab.get(paths.NOTE_HELP_LABEL, "")) if note else None


# Whether a VPN exit's tunnel carries traffic right now: a TLS handshake from
# inside its namespace (the gateway shares it) with the addresses gluetun's own
# check dials. TLS, not just a connect: the server's certificate comes back in
# full-size packets, so a tunnel whose MTU is too big fails it too. Measured on
# the dev VM (2026-11-13): after a 3-minute outage of the server, WireGuard was
# back 2 s and OpenVPN 14 s after it answered again, by themselves, nothing
# leaking meanwhile; gluetun's own check noticed only after ~3 minutes and still
# said "failed" 45 s after traffic flowed. This lets the app say so meanwhile.
TUNNEL_PROBE_ADDRESSES = ("1.1.1.1", "9.9.9.9")
_TUNNEL_PROBE = """
import socket, ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
for host in sys.argv[1:]:
    try:
        with socket.create_connection((host, 443), 4) as s, ctx.wrap_socket(s):
            sys.exit(0)
    except OSError:
        pass
sys.exit(1)
"""
_tunnel_checked: dict[str, tuple[float, bool]] = {}


def tunnel_passes(ex, *, max_age: float = 15.0) -> bool | None:
    """Does a running VPN exit's tunnel carry traffic now? None for an exit that
    is not a tunnel exit, or whose gateway is not running. Answers younger than
    `max_age` seconds are reused: a window asks every few seconds."""
    if tunnel_of(ex) is None:
        return None
    now = time.monotonic()
    if (hit := _tunnel_checked.get(ex.id)) and now - hit[0] < max_age:
        return hit[1]
    name = paths.gateway_name(ex.id)
    if not podman.is_running(name):
        _tunnel_checked.pop(ex.id, None)
        return None
    try:
        args = ["python3", "-c", _TUNNEL_PROBE, *TUNNEL_PROBE_ADDRESSES]
        passes = podman.exec_(name, args, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        passes = False
    _tunnel_checked[ex.id] = (time.monotonic(), passes)
    return passes


TUNNEL_SILENT_HINT = (
    "The VPN server has not answered for a moment. WireGuard and OpenVPN keep "
    "trying and come back by themselves once it answers again; nothing leaves the "
    "exit meanwhile."
)


def exit_logs(ex, lines: int = 200) -> list[tuple[str, str]]:
    """(container, recent log) for the containers behind an exit, so someone can
    see whether the provider connected and what any error is: the module's own
    container (Mysterium/VPN node, the tor/9proxy provider), its tunnel adapter
    where there is one, and the gateway — whichever exist right now."""
    out: list[tuple[str, str]] = []
    if not podman.available():
        return out
    module = ex.endpoint.module
    if providers.manages(module):
        try:
            prov, manifest = providers.load(module)
            ctx = providers.context_for(module, manifest)
            for name in (
                providers.container_of(module, _provider_lease(ex)),
                ctx.adapter_name(_provider_lease(ex)),
            ):
                if podman.exists(name):
                    out.append((name, podman.logs(name, tail=lines)))
        except providers.ProviderError:
            pass
    gw = paths.gateway_name(ex.id)
    if podman.exists(gw):
        out.append((gw, podman.logs(gw, tail=lines)))
    return out


def measure_exit(gateway: str, url: str | None = None) -> ExitInfo:
    """What the world sees, asked from inside the namespace through the forwarder —
    so it works for every exit, including provider exits the host cannot reach.
    The ip-echo services in endpoint.GEO_URLS are asked in turn (or the one
    given): one may refuse an exit the next one serves."""
    failures: list[str] = []
    for geo in [url] if url else list(endpoint.GEO_URLS):
        proc = podman.exec_(gateway, ["kf-exitinfo", geo], timeout=45)
        if proc.returncode != 0:
            failures.append((proc.stderr or proc.stdout).strip() or f"{geo}: exit probe failed")
            continue
        try:
            return endpoint.parse_geo(proc.stdout)
        except endpoint.EndpointError as exc:
            failures.append(f"{geo}: {exc}")
    raise GatewayError("; ".join(failures) or "exit probe failed")


# --------------------------------------------------------------- housekeeping
def running() -> list[dict]:
    """Every gateway kiwi-proxy knows of, with its labels: what `ps` and consumers
    (kiwi-pentesting) list."""
    out = []
    for c in podman.ps(labels={paths.ROLE_LABEL: "gateway"}):
        lab = c.get("Labels") or {}
        out.append(
            {
                "name": (c.get("Names") or [""])[0],
                "exit_id": lab.get(paths.EXIT_LABEL),
                "state": c.get("State"),
                "app": lab.get("app"),
                "module": lab.get(paths.MODULE_LABEL),
                "lease": lab.get(paths.LEASE_LABEL),
                "expose": lab.get(paths.EXPOSE_LABEL),
            }
        )
    return out


def heal() -> list[str]:
    """Restart the provider behind a running gateway when it has died — a tunnel
    node whose session ended fails closed and exits — so the exit comes back on
    its own; the gateway, its members and its pinned address stay. If the new
    provider comes up on another address the gateway is torn down instead
    (reconcile's rule). Returns the gateways healed; a provider that will not
    come back is reported in the list as "name: why" and the gateway left as is
    (closed), for the next round."""
    healed: list[str] = []
    for gw in running():
        if gw["state"] != "running" or not gw["module"] or not gw["exit_id"]:
            continue
        with lifecycle(gw["exit_id"]):  # never beside a start or stop of the same exit
            _heal_one(gw, healed)
    return healed


def maintain() -> list[str]:
    """What a running exit needs before it fails: a module's `tunnel_due(ctx,
    lease)` says a tunnel wants a fresh start (vpn: a Riseup certificate within a
    week of its end), and the tunnel is started again inside its namespace's
    holder — the gateway and its members stay, and the start renews what it
    must. Run daily by the timer (`kiwi-proxy maintain`). Returns what it did or
    could not do, one line each."""
    done: list[str] = []
    for gw in running():
        if gw["state"] != "running" or not gw["module"] or not gw["exit_id"]:
            continue
        module = gw["module"]
        try:
            prov, manifest = providers.load(module)
        except providers.ProviderError:
            continue
        due = getattr(prov, "tunnel_due", None)
        if not callable(due) or manifest.joins != "tunnel":
            continue
        ctx = providers.context_for(module, manifest)
        try:
            why = due(ctx, gw["lease"])
        except Exception:  # noqa: BLE001 - a daily look, not a command
            continue
        if not why:
            continue
        try:
            ex = exits.load(gw["exit_id"])
        except exits.ExitError:
            continue
        holder = ctx.holder_name(selection.lease_for(ex))
        if not podman.is_running(holder):
            done.append(f"{ex.name}: {why}; restart the exit to renew it (started before 0.31)")
            continue
        with lifecycle(ex.id):
            podman.rm(ctx.container_name(selection.lease_for(ex)))
            try:
                _provider_up(prov, ctx, with_lent_port(ex))
            except providers.ProviderError as exc:
                done.append(f"{ex.name}: {why}; the tunnel did not come back: {exc}")
                continue
        done.append(f"{ex.name}: {why}; tunnel started again, renewed")
    return done


def _heal_one(gw: dict, healed: list[str]) -> None:
    module = gw["module"]
    if not providers.manages(module):
        return
    if providers.lease_alive(module, gw["lease"]):
        return
    try:
        ex = exits.load(gw["exit_id"])
    except exits.ExitError:
        return
    if podman.container_env(gw["name"], "KF_UPSTREAM") == "direct":
        holder = holder_of(ex)
        if holder and podman.is_running(holder):
            # The namespace lives on in its holder, and with it the tunnel's
            # firewall: nothing left while the tunnel was down. A new tunnel joins
            # the same namespace; the gateway and its members stay.
            try:
                prov, manifest = providers.load(module)
                _provider_up(prov, providers.context_for(module, manifest), with_lent_port(ex))
            except providers.ProviderError as exc:
                healed.append(f"{gw['name']}: the VPN tunnel did not come back: {exc}")
                return
            healed.append(f"{gw['name']}: the VPN tunnel came back")
            return
        # Started before 0.31: the gateway lived in the tunnel's own namespace,
        # which went with it. Fail closed; the next start brings a new tunnel.
        down(gw["exit_id"])
        healed.append(f"{gw['name']}: the VPN tunnel ended; taken down")
        return
    pinned = podman.container_env(gw["name"], "KF_ENDPOINT_IP")
    try:
        prov, manifest = providers.load(module)
        ctx = providers.context_for(module, manifest)
        prov.down(ctx, lease=selection.lease_for(ex))
        ep = _provider_up(prov, ctx, ex)
    except providers.ProviderError as exc:
        healed.append(f"{gw['name']}: {exc}")
        return
    if pinned and ep.host != pinned:
        down(gw["exit_id"])  # not the address the firewall permits: fail closed
        healed.append(f"{gw['name']}: provider came back on {ep.host}, not {pinned}; torn down")
        return
    healed.append(gw["name"])


def reconcile() -> list[str]:
    """Fail closed any running gateway whose permitted provider address has drifted.

    Providers get a deterministic static IP, so this should never fire; it is a
    backstop. If a gateway's pinned KF_ENDPOINT_IP no longer matches its provider's
    current bridge address, the gateway's firewall would be pointing at whatever now
    holds that address — a wrong exit, and in account-auth mode a credential leak —
    so the gateway is torn down (its members lose their route) rather than left live.
    """
    stopped = []
    for gw in running():
        if gw["state"] != "running" or not gw["module"] or not gw["exit_id"]:
            continue
        if not providers.manages(gw["module"]):
            continue
        pinned = podman.container_env(gw["name"], "KF_ENDPOINT_IP")
        current = podman.container_ip(
            providers.container_of(gw["module"], gw["lease"]), paths.PROVIDERS_NETWORK
        )
        if pinned and current and pinned != current:
            down(gw["exit_id"])
            stopped.append(gw["name"])
    return stopped


def reap() -> list[str]:
    """Tear down gateways nobody uses: exited ones, and running ones with no running
    member that are neither held nor exposed on the host. Then reconcile. Safe to
    call at any time."""
    cleaned = []
    for gw in running():
        if not gw["exit_id"]:
            continue
        with lifecycle(gw["exit_id"]):  # a start of it finishes first; then look again
            try:
                st = podman.state(gw["name"])
                if st == "absent":
                    continue
                if st == "running" and (
                    held(gw["exit_id"])
                    or gw["expose"]
                    or _running_dependents(gw["name"])
                    or _just_started(gw["name"])
                ):
                    continue
            except podman.PodmanError:
                continue  # not known is not "unused"
            _down(gw["exit_id"])
            cleaned.append(gw["name"])
    return cleaned + reconcile()


def _just_started(name: str) -> bool:
    """Started under REAP_GRACE ago: a consumer may be about to join it."""
    started = podman.labels(name).get(STARTED_LABEL)
    try:
        return time.time() - int(started) < REAP_GRACE
    except (TypeError, ValueError):
        return False
