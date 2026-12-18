"""Blocking resolver configuration.

dnscrypt-proxy in the gateway, upstream DoH over TCP through the exit's own
SOCKS5 upstream — so DNS resolves from the same place the traffic exits, which is
what makes per-port residential IPs geo-consistent without EDNS Client Subnet.

Stamps are resolved on the *host* at sync time rather than letting the container
fetch a resolver list at startup: one less thing that can fail inside a
namespace whose only route is a proxy.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import tempfile
import urllib.request
from collections.abc import Iterator
from pathlib import Path

from . import paths

RESOLVERS_URL = "https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md"

# our name -> the entry name in public-resolvers.md
UPSTREAMS: dict[str, str] = {
    "google": "google",
    "cloudflare": "cloudflare",
    "quad9": "quad9-doh-ip4-port443-filter-pri",
}
DEFAULT_UPSTREAM = "google"
# How the services are listed, and what a new exit asks (all of them: the
# resolver uses the fastest that answers, so one that fails costs nothing).
SERVICE_ORDER = ["quad9", "cloudflare", "google"]


def clean_services(names) -> list[str]:
    """Known services only, each once, in the order given (a retired one, such
    as Mullvad, is left out)."""
    return [n for n in dict.fromkeys(names or []) if n in UPSTREAMS]


BLOCKLISTS: dict[str, str] = {
    # Bare domains, and "example.com blocks example.com and subdomain.example.com
    # but not thiseexample.com" — exactly dnscrypt-proxy's bare-name rule, so it
    # feeds blocked_names with no conversion.
    "oisd-big": "https://big.oisd.nl/domainswild2",
    "oisd-small": "https://small.oisd.nl/domainswild2",
    "oisd-nsfw": "https://nsfw.oisd.nl/domainswild2",
}

LISTEN_ADDR = "127.0.0.2"  # 127.0.0.1 is taken by pasta/pod DNS
LISTEN_PORT = 53

_SECTION = re.compile(r"^##\s+(\S+)\s*$")
_STAMP = re.compile(r"^(sdns://\S+)\s*$")


def fetch_stamps(timeout: int = 30) -> dict[str, str]:
    """name -> sdns:// stamp, parsed from the published resolver list."""
    with urllib.request.urlopen(RESOLVERS_URL, timeout=timeout) as resp:  # noqa: S310
        raw = resp.read(MAX_STAMPS_BYTES + 1)
    if len(raw) > MAX_STAMPS_BYTES:
        raise RuntimeError("the resolver list is far bigger than it should be")
    text = raw.decode("utf-8", "replace")
    stamps: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        if m := _SECTION.match(line):
            current = m.group(1)
        elif current and (m := _STAMP.match(line.strip())):
            stamps.setdefault(current, m.group(1))
    return stamps


# A list bigger than this is not a list: stop reading rather than fill the disk.
MAX_LIST_BYTES = 256 * 1024 * 1024
MAX_STAMPS_BYTES = 8 * 1024 * 1024


@contextlib.contextmanager
def _locked(name: str) -> Iterator[None]:
    """One writer per file at a time, across processes: the daily timer and a
    `dns update` by hand never interleave."""
    d = paths.blocklists_dir() / ".locks"
    d.mkdir(parents=True, exist_ok=True)
    with open(d / f"{name}.lock", "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _replace(dest: Path, write) -> None:
    """Write through a unique temporary file beside `dest`, then one rename: a
    reader sees the old file or the new one, never half of either."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            write(fh)
        os.chmod(tmp, 0o644)  # the gateway's user reads it through the mount
        os.replace(tmp, dest)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class StampsIncomplete(RuntimeError):
    """The published list lacks a service's stamp. What could be cached was:
    the new stamps, and the old one of a service the list no longer has."""

    def __init__(self, missing: list[str], kept: list[str], cached: dict[str, str]) -> None:
        self.missing, self.kept, self.cached = missing, kept, cached
        gone = [m for m in missing if m not in kept]
        bits = []
        if kept:
            bits.append(
                f"{', '.join(kept)}: not in the resolver list now; the cached stamp is kept"
            )
        if gone:
            bits.append(f"{', '.join(gone)}: not in the resolver list; exits skip it")
        super().__init__("; ".join(bits))


def sync_stamps() -> dict[str, str]:
    """Cache the stamps we care about next to the blocklists. A service the
    published list no longer has keeps the stamp cached before (a list that
    drops one must not take the others with it); StampsIncomplete says which,
    after the rest is written."""
    wanted = set(UPSTREAMS.values())
    found = {k: v for k, v in fetch_stamps().items() if k in wanted}
    old = load_stamps()
    missing = sorted(wanted - set(found))
    kept = [m for m in missing if old.get(m)]
    cached = {**{m: old[m] for m in kept}, **found}
    if not cached:
        raise RuntimeError("the resolver list has none of the stamps kiwi-proxy uses")
    out = paths.blocklists_dir() / "stamps.txt"
    text = "".join(f"{k} {v}\n" for k, v in sorted(cached.items())).encode()
    with _locked("stamps"):
        _replace(out, lambda fh: fh.write(text))
    if missing:
        raise StampsIncomplete(missing, kept, cached)
    return cached


def load_stamps() -> dict[str, str]:
    path = paths.blocklists_dir() / "stamps.txt"
    if not path.exists():
        return {}
    return dict(line.split(" ", 1) for line in path.read_text().splitlines() if " " in line)


def fetch_blocklist(name: str, timeout: int = 120) -> Path:
    url = BLOCKLISTS.get(name)
    if not url:
        raise KeyError(f"unknown blocklist {name!r}")
    dest = paths.blocklists_dir() / f"{name}.txt"

    def stream(fh) -> None:
        size = 0
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310
            while chunk := resp.read(1 << 20):
                size += len(chunk)
                if size > MAX_LIST_BYTES:
                    raise RuntimeError(f"blocklist {name} is over {MAX_LIST_BYTES >> 20} MB")
                fh.write(chunk)
        if size < 1024:
            raise RuntimeError(f"blocklist {name} came back suspiciously small")

    # Streamed to a temporary file; a download that fails or is cut short
    # leaves the last good copy in place.
    with _locked(name):
        _replace(dest, stream)
    return dest


def missing_lists(names: list[str]) -> list[str]:
    """Lists an exit asks for that have not been downloaded: filtering wanted but
    not happening, which is not the same as filtering switched off."""
    return [n for n in names if not (paths.blocklists_dir() / f"{n}.txt").exists()]


DEFAULT_BLOCKLISTS = ["oisd-big"]


def merged_name(names: list[str]) -> str:
    """The merged file for one set of lists. Exits with different lists must not
    share a file — merging one set used to overwrite the other's. The default set
    keeps the name it always had (kiwi-fox's doctor looks for it)."""
    key = sorted(set(names))
    if key == DEFAULT_BLOCKLISTS:
        return "blocked-names.txt"
    return "blocked-names-" + ("+".join(key) if key else "none") + ".txt"


def _sources(names: list[str]) -> str:
    """What a merged file was made from: each list's size and change time, or
    that it was missing. Equal means the merge would come out the same."""
    out = []
    for name in names:
        try:
            st = (paths.blocklists_dir() / f"{name}.txt").stat()
            out.append([name, st.st_size, st.st_mtime_ns])
        except OSError:
            out.append([name, None, None])
    return json.dumps(out)


MERGES = 0  # how many merges ran in this process (tests and measurements)


def merged_blocklist(names: list[str]) -> Path:
    """One file per set of lists for the container to read, replaced atomically
    so a gateway reading it mid-update never sees half a list. Merged only when
    a list changed since the last merge: starting a gateway reuses the file."""
    global MERGES
    out = paths.blocklists_dir() / merged_name(names)
    sig_file = out.with_name(f".{out.name}.sources")
    with _locked(out.name):
        sources = _sources(names)
        with contextlib.suppress(OSError):
            if out.exists() and sig_file.read_text() == sources:
                return out
        seen: set[str] = set()
        lines: list[str] = []
        for name in names:
            path = paths.blocklists_dir() / f"{name}.txt"
            if not path.exists():
                continue
            for raw in path.read_text(errors="replace").splitlines():
                entry = raw.strip()
                if not entry or entry.startswith(("#", "!")):
                    continue
                if entry not in seen:
                    seen.add(entry)
                    lines.append(entry)
        data = ("\n".join(lines) + "\n").encode()
        _replace(out, lambda fh: fh.write(data))
        _replace(sig_file, lambda fh: fh.write(sources.encode()))
        MERGES += 1
    return out


def blocked(name: str, entries: set[str]) -> bool:
    """dnscrypt-proxy's bare-name rule, which the forwarder applies too: an entry
    blocks the name itself and every name under it, never a lookalike."""
    labels = name.lower().rstrip(".").split(".")
    return any(".".join(labels[i:]) in entries for i in range(len(labels)))


def toml_config(
    upstreams: list[str] | str, *, blocklist: str | None, forwarder: str, forwarder_port: int
) -> str:
    """dnscrypt-proxy config. `proxy` + `force_tcp` is the documented way to run
    over a SOCKS5 that carries no UDP. With several services it asks the fastest
    that answers (lb_strategy 'first'); one that is down is skipped."""
    wanted = clean_services([upstreams] if isinstance(upstreams, str) else upstreams)
    stamps = load_stamps()
    asked = [UPSTREAMS[u] for u in wanted or [DEFAULT_UPSTREAM]]
    # A service without a stamp (the published list dropped it) is left out
    # while another one answers; with none, the exit cannot resolve.
    names = [n for n in asked if stamps.get(n)]
    if not names:
        raise RuntimeError(
            f"no cached stamp for {', '.join(repr(n) for n in asked)}; "
            "run `kiwi-proxy dns sync` first"
        )
    server_names = ", ".join(f"'{n}'" for n in names)
    # No lists, no section: dnscrypt-proxy does not start on a file that is not there.
    blocked = f"[blocked_names]\nblocked_names_file = '{blocklist}'\n" if blocklist else ""
    statics = "".join(f"\n[static.'{n}']\nstamp = '{stamps[n]}'\n" for n in names)
    return f"""# generated by kiwi-proxy — do not edit
listen_addresses = ['{LISTEN_ADDR}:{LISTEN_PORT}']
max_clients = 64
ipv4_servers = true
ipv6_servers = false
dnscrypt_servers = false
doh_servers = true
odoh_servers = false
require_dnssec = false
require_nolog = false
require_nofilter = false
server_names = [{server_names}]
# the fastest of them that answers
lb_strategy = 'first'

# No plain DNS ever: the stamps carry their servers' addresses, so nothing needs
# bootstrapping, the system resolver is never asked, and the start does not wait
# for a route to a plain DNS server (the gateway's own readiness check decides).
ignore_system_dns = true
netprobe_timeout = 0

# Every query leaves through this exit's own upstream, over TCP because SOCKS5
# carries no UDP. The gateway firewall is the guarantee, not this setting: a
# query that tries to go direct is dropped, never leaked.
proxy = 'socks5://{forwarder}:{forwarder_port}'
force_tcp = true

timeout = 7000
keepalive = 30
cache = true
cache_size = 4096
cache_min_ttl = 600
cache_max_ttl = 86400
cache_neg_min_ttl = 60
cache_neg_max_ttl = 600

block_ipv6 = true
blocked_query_response = 'refused'

{blocked}{statics}"""
