# For apps that use exits

This page is for authors of apps that use kiwi-proxy's exits, which this page
calls *consumers*: kiwi-fox, kiwi-custodia, kiwi-pentesting, or your own
scripts. It says what a consumer can rely on. There are two ways in: the Python
package `kiwi_proxy`, for apps written in Python such as kiwi-fox, and the
command line with `--json`, for anything else. Both see the same exits and the
same gateways.

## The contract

- A gateway is a container named `paths.gateway_name(exit_id)` (`kf-gw-<id[:12]>`).
  Join it with `--network container:<name>`. A member has no network namespace of
  its own.
- Inside: SOCKS5 at **`127.0.0.1:1080`** (no auth for members), and in resolver mode
  a DNS resolver at **`127.0.0.2:53`**. A member has its own mount namespace, so it
  mounts `Gateway.resolv_conf` at `/etc/resolv.conf` (`--dns` cannot be combined
  with `--network container:`). In remote mode there is no resolver: use
  `socks5h` so names go to the exit.
- **Fail closed.** If the gateway stops, members lose their connection. "Not running" is
  a hard stop for a consumer, never a reason to fall back to a direct connection.
- **Members go with the gateway.** `down`, a replace and `reap` remove whoever
  joined, because podman cannot move a container to another namespace. A member
  whose contents matter labels itself `kiwi-proxy.snapshot=<image>`: kiwi-proxy
  commits it to that image before removing it, and leaves it in place when the
  commit fails (`GatewayError`). The consumer starts the next one from that image.
- Credentials are podman secrets; a consumer never reads or needs them.
- Every gateway carries `kiwi-proxy.role=gateway` and `kiwi-proxy.exit=<exit id>`;
  `app` and any further labels are the consumer's own.

## Python

`install.sh` puts the package at `$KIWI_PREFIX/lib/kiwi-proxy` (default
`~/.local/lib/kiwi-proxy`); a consumer's launcher adds that to `PYTHONPATH`. In a
checkout, a sibling `../kiwi-proxy/src` does the same for tests.

```python
from kiwi_proxy import exits, gateway
from kiwi_proxy.models import DnsConfig, Endpoint

# An exit is a proxy the user defined (kiwi-proxy add, or the app). Keep its id;
# a consumer may create one too (`owner` says who), and `exit_id=` lets it pick the
# id when a gateway name others already know must survive.
ex = exits.resolve_ref("kiwi-master-tor")   # by name or id prefix; exits.load(id)

gw = gateway.up(
    ex,
    password=None,                          # kiwi-proxy's own secret store holds it
    labels={"app": "kiwi-fox", "kiwi-fox.role": "gateway"},
)
gw.name          # "kf-gw-…": --network container:<this>
gw.resolv_conf   # mount at /etc/resolv.conf, or None in remote DNS mode
gw.info          # ExitInfo measured on the host or through the gateway, or None
gw.reused        # True: it was already up with these settings (someone else uses it)
gw.notes         # human-readable lines worth showing

gateway.release(ex.id, ignore=(my_container,))   # done; gone unless still used or held
gateway.down(ex.id)                               # gone, with everyone inside
```

| Call | Use |
| --- | --- |
| `exits.create / load / save / list_exits / resolve_ref / delete` | the store |
| `gateway.up(ex, *, password, expose_password, labels, replace, keep, measure)` | bring up / reuse |
| `gateway.release(exit_id, *, ignore)` / `gateway.down(exit_id)` | let go / tear down |
| `gateway.is_up(exit_id)`, `gateway.running()` | state; `running()` lists every gateway with its labels |
| `gateway.measure_exit(name)` | the exit as the world sees it, from inside |
| `gateway.probe(ex)` | the same for an exit that may be down: brought up for the measurement and taken down again |
| `gateway.is_tunnel(ex)` | whether the exit is a VPN exit, whose members get TCP and UDP |
| `gateway.tunnel_passes(ex, max_age=15)` | for a running VPN exit, whether its tunnel carries traffic now (`None` for other exits); answers younger than `max_age` seconds are reused |
| `gateway.provider_note(ex)` | what the exit's module says about its running container, as `(words, why)`, e.g. a fitted MTU; `None` when it says nothing |
| `gateway.plan(ex, password, measure=)` | the upstream without starting anything (pre-flight) |
| `gateway.gateway_spec(...)`, `gateway.write_resolv_conf(ex)` | building blocks, for a consumer with special needs |
| `gateway.reap()`, `gateway.reconcile()` | housekeeping, safe at any time |
| `endpoint.parse(spec)` | `socks5://…`, `host:port:user:pass` → `(Endpoint, password)`; errors show `endpoint.redact(spec)` |
| `exits.commit(ex, {kind: password or None})` | save an exit and its passwords together; everything is put back if a step fails |
| `providers.*` | modules: `discover`, `load`, `context_for`, `manages` |
| `setup.run(progress)` | build the gateway image, DNS data, module images |

Errors: `exits.ExitError`, `gateway.GatewayError`, `endpoint.EndpointError` (alias
`ProxyError`), `providers.ProviderError`, `podman.PodmanError`.

The exit's `socks_auth` decides what the forwarder does with a member's own SOCKS
credentials: `inject` (default) answers no-auth; `passthrough` carries Tor Browser's
per-site credentials upstream behind the exit's token.

## CLI

```
kiwi-proxy list --json           [{id, name, endpoint, dns, expose, owner, gateway, running, held, …}]
kiwi-proxy show NAME --json      one of those
kiwi-proxy up NAME --json        {exit_id, name, network, forwarder, resolver, resolv_conf, expose, info, reused, notes}
kiwi-proxy name NAME             the gateway container, for --network container:
kiwi-proxy check NAME --json     {ip, country, city, timezone, asn, seen}
kiwi-proxy ps --json             [{name, exit_id, state, app, module, lease, expose}]
kiwi-proxy down NAME
```

`up` from the CLI holds the exit (it stays until `down`), which is what a headless
consumer wants: kiwi-pentesting brings an identity's exit up without a browser,
runs its tools in it, and downs it.

## Sharing an exit

One exit, one gateway, any number of members: two browser profiles on the same
exit, a pentest tool beside them, a `kiwi-proxy up` for the host port — all in the
same namespace, behind the same token and the same DNS. `up()` hands the running
gateway back (`reused=True`); each member calls `release(ex.id, ignore=(me,))` when
it is done, and the gateway goes with the last one unless held. Members that must be
kept apart use separate exits.

## kiwi-fox

Since kiwi-fox 0.4 a profile references an exit by id (`profile.exit`), or none at
all (the browser on the host's own connection). `kiwi-fox new NAME ENDPOINT` and
`new NAME --module tor` create the exit as a shortcut, named after the profile and
with `owner="kiwi-fox"`; `new NAME --exit EXIT` uses one that exists. Profiles from
before 0.4 keep the exit that was registered under their own id, so their gateway
names and Tor tokens do not change. kiwi-fox brings the exit up at launch, joins
the browser, and calls `release(exit_id, ignore=(browser,))` when the window
closes. Its launch-time pre-flight (`gateway.plan`) still decides a Camoufox
profile's region before the window opens.

## kiwi-pentesting

It drives the CLI (`core/proxyclient.py`, `docs/kiwi-proxy-integration.md` there):

- `kiwi-proxy list --json` for every exit, including ones with no browser, and
  `kiwi-proxy ps --json` / the `kiwi-proxy.role=gateway` label for running gateways
  from any app; kiwi-fox's own label (`kiwi-fox.role=gateway`) is its fallback;
- `kiwi-proxy up <name> --json` to bring an identity up headless, then `name` to
  join; `kiwi-proxy down <name>` when done;
- `kiwi-proxy check <name> --json` to measure the exit without a probe container
  of its own.

## Lending a port for a session

An app that needs an exit as a port on the host for a while, without changing
the exit (Kiwi Hotspot), borrows one:

```bash
kiwi-proxy acquire NAME --for OWNER --json   # {"handle", "listener": "127.0.0.1:PORT", "mode", "ready", "temporary", …}
kiwi-proxy relinquish HANDLE --for OWNER
```

An exit with a loopback port of its own (no user) is used as it is. Any other
gets a port that is never saved, only when its gateway is down or nobody is in
it; an exit in use is refused, never restarted. Containers can join the same
gateway meanwhile. An open handle counts as a hold. Giving the last one back
stops the gateway only when lending started it and nobody else holds or uses
it. Acquiring again for the same owner gives the same handle; handles are kept
per exit id, so a rename does not lose them. Python: `kiwi_proxy.acquire`.

`127.0.0.1` belongs to every user of the computer. With `--with-password`, a lent
port asks for a user and a password made for the session, which the answer carries
as `username` and `password`. They are kept in your runtime directory until the
port is given back, and in no setting of the exit. An exit's own host port is used
as you set it up; then both are empty.

## Something on the host

No API at all: `kiwi-proxy add NAME … --expose PORT`, `kiwi-proxy up NAME`, and point
the application at `socks5h://127.0.0.1:PORT`.
