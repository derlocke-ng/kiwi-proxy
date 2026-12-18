"""D1: the merged list is made once per change of its sources, a reused
gateway rewrites nothing, and downloads never replace a good copy with a bad
one."""

from __future__ import annotations

import io
import os
import statistics
import threading
import time
import urllib.request

import pytest

from kiwi_proxy import dns, gateway, paths
from kiwi_proxy.models import DnsConfig

N = 220_000
REAL_LOAD_STAMPS = dns.load_stamps  # the `lists` fixture stubs it


@pytest.fixture
def lists(monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", lambda: {k: "sdns://x" for k in dns.UPSTREAMS.values()})
    d = paths.blocklists_dir()
    d.mkdir(parents=True, exist_ok=True)
    (d / "oisd-big.txt").write_text("".join(f"host{i}.example\n" for i in range(N)))
    (d / "oisd-nsfw.txt").write_text("nsfw.example\n")
    return d


def _merges():
    return dns.MERGES


def _start_files(ex):
    """What a gateway start writes, as _up calls it."""
    cfg, resolv = gateway.prepare_dns(ex)
    spec = gateway.gateway_spec(ex, "1.2.3.4")
    gateway.config_hash(spec, cfg)
    return [
        p for p in (cfg, resolv, paths.blocklists_dir() / dns.merged_name(ex.dns.blocklists)) if p
    ]


def test_one_start_merges_once_and_a_reuse_rewrites_nothing(lists, new_exit):
    ex = new_exit()
    before = _merges()
    files = _start_files(ex)
    assert _merges() - before == 1, "one merge per start, not three"
    times = [f.stat().st_mtime_ns for f in files]
    _start_files(ex)
    _start_files(ex)
    assert _merges() - before == 1, "unchanged sources: no merge"
    assert [f.stat().st_mtime_ns for f in files] == times, "unchanged: nothing rewritten"


def test_a_changed_list_is_merged_again(lists, new_exit):
    ex = new_exit()
    _start_files(ex)
    before = _merges()
    (lists / "oisd-big.txt").write_text("fresh.example\n")
    os.utime(lists / "oisd-big.txt", ns=(1, 1))
    _start_files(ex)
    assert _merges() - before == 1
    assert (lists / "blocked-names.txt").read_text() == "fresh.example\n"


def test_a_list_that_arrives_later_is_merged_in(lists, new_exit):
    ex = new_exit(dns=DnsConfig(blocklists=["oisd-big", "oisd-small"]))
    _start_files(ex)
    assert dns.missing_lists(ex.dns.blocklists) == ["oisd-small"]
    (lists / "oisd-small.txt").write_text("small.example\n")
    _start_files(ex)
    assert "small.example" in (lists / dns.merged_name(ex.dns.blocklists)).read_text()
    assert dns.missing_lists(ex.dns.blocklists) == []


def test_no_lists_writes_no_list(lists, new_exit):
    ex = new_exit(dns=DnsConfig(blocklists=[]))
    before = _merges()
    gateway.prepare_dns(ex)
    spec = gateway.gateway_spec(ex, "1.2.3.4")
    assert _merges() == before and "KF_BLOCKLIST" not in spec.env


def test_remote_mode_still_gets_its_list(lists, new_exit):
    ex = new_exit(dns=DnsConfig(mode="remote"))
    cfg, resolv = gateway.prepare_dns(ex)
    assert cfg is None and resolv is None
    assert (lists / "blocked-names.txt").exists()


@pytest.mark.filterwarnings("error::pytest.PytestUnhandledThreadExceptionWarning")
def test_concurrent_starts_merge_once(lists, new_exit):
    ex = new_exit()
    before = _merges()
    threads = [threading.Thread(target=gateway.prepare_dns, args=(ex,)) for _ in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert _merges() - before == 1
    assert sum(1 for _ in (lists / "blocked-names.txt").open()) == N


# ------------------------------------------------------------------ downloads
class Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Broken(Resp):
    def read(self, n=-1):
        chunk = super().read(n)
        if not chunk:
            raise OSError("connection reset (fake)")
        return chunk


def test_a_cut_download_keeps_the_good_copy(lists, monkeypatch):
    good = (lists / "oisd-big.txt").read_text()
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: Broken(b"x" * 5000))
    with pytest.raises(OSError):
        dns.fetch_blocklist("oisd-big")
    assert (lists / "oisd-big.txt").read_text() == good
    assert not [f for f in lists.iterdir() if f.name.endswith(".tmp")]


def test_an_oversized_download_is_stopped(lists, monkeypatch):
    monkeypatch.setattr(dns, "MAX_LIST_BYTES", 10_000)
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: Resp(b"a.example\n" * 5000))
    with pytest.raises(RuntimeError, match="over"):
        dns.fetch_blocklist("oisd-big")
    assert sum(1 for _ in (lists / "oisd-big.txt").open()) == N


def test_a_small_download_keeps_the_good_copy(lists, monkeypatch):
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: Resp(b"a.example\n"))
    with pytest.raises(RuntimeError, match="small"):
        dns.fetch_blocklist("oisd-big")
    assert sum(1 for _ in (lists / "oisd-big.txt").open()) == N


def test_a_service_the_list_dropped_keeps_its_cached_stamp(lists, monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", REAL_LOAD_STAMPS)
    """The published list drops a service (as it dropped Mullvad's in December
    2026): the others are still updated, and the dropped one's old stamp stays."""
    out = lists / "stamps.txt"
    every = sorted(dns.UPSTREAMS.values())
    out.write_text("".join(f"{n} sdns://old-{n}\n" for n in every))
    monkeypatch.setattr(
        dns, "fetch_stamps", lambda: {n: f"sdns://new-{n}" for n in every if n != "cloudflare"}
    )
    with pytest.raises(dns.StampsIncomplete, match="cloudflare: not in the resolver list now"):
        dns.sync_stamps()
    got = dict(line.split(" ", 1) for line in out.read_text().splitlines())
    assert got["cloudflare"] == "sdns://old-cloudflare"
    assert all(got[n] == f"sdns://new-{n}" for n in every if n != "cloudflare")


def test_a_fresh_install_gets_every_stamp_the_list_has(lists, monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", REAL_LOAD_STAMPS)
    out = lists / "stamps.txt"
    every = sorted(dns.UPSTREAMS.values())
    monkeypatch.setattr(
        dns, "fetch_stamps", lambda: {n: f"sdns://{n}" for n in every if n != "cloudflare"}
    )
    with pytest.raises(dns.StampsIncomplete, match="exits skip it"):
        dns.sync_stamps()
    assert len(out.read_text().splitlines()) == len(every) - 1, "the rest is written"


def test_a_list_with_none_of_them_changes_nothing(lists, monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", REAL_LOAD_STAMPS)
    out = lists / "stamps.txt"
    out.write_text("google sdns://old\n")
    monkeypatch.setattr(dns, "fetch_stamps", lambda: {"other": "sdns://x"})
    with pytest.raises(RuntimeError):
        dns.sync_stamps()
    assert out.read_text() == "google sdns://old\n"


def test_the_resolver_skips_a_service_without_a_stamp(monkeypatch):
    monkeypatch.setattr(
        dns, "load_stamps", lambda: {"quad9-doh-ip4-port443-filter-pri": "sdns://q"}
    )
    cfg = dns.toml_config(
        ["quad9", "cloudflare"], blocklist="/b", forwarder="127.0.0.1", forwarder_port=1
    )
    assert "quad9-doh" in cfg and "cloudflare" not in cfg
    monkeypatch.setattr(dns, "load_stamps", lambda: {})
    with pytest.raises(RuntimeError, match="dns sync"):
        dns.toml_config(["cloudflare"], blocklist="/b", forwarder="127.0.0.1", forwarder_port=1)


def test_show_tells_a_missing_list_from_one_switched_off(lists, capsys, empty_podman):
    from kiwi_proxy import cli, exits
    from kiwi_proxy.models import Endpoint

    exits.create(
        "a", Endpoint(host="10.64.0.1", port=1080), dns=DnsConfig(blocklists=["oisd-small"])
    )
    exits.create("b", Endpoint(host="10.64.0.1", port=1080), dns=DnsConfig(blocklists=[]))
    cli.main(["show", "a"])
    assert "not downloaded yet" in capsys.readouterr().out
    cli.main(["show", "b"])
    out = capsys.readouterr().out
    assert "not downloaded" not in out and "off" in out


# --------------------------------------------------------------- measurement
def test_measure_the_start_path(lists, new_exit, capsys):
    """The fix plan's workload: seven runs; the first start merges, the rest
    reuse. Timing is printed as supporting data, not asserted."""
    ex = new_exit()
    first, rest = [], []
    for i in range(7):
        if i == 0 or i == 4:
            os.utime(lists / "oisd-big.txt", ns=(i + 1, i + 1))  # a list update
        t0 = time.perf_counter()
        before = _merges()
        _start_files(ex)
        (first if _merges() > before else rest).append(time.perf_counter() - t0)
    assert len(first) == 2 and len(rest) == 5
    with capsys.disabled():
        print(
            f"\n  D1: {N} names; merge start median {statistics.median(first) * 1000:.0f} ms, "
            f"reuse median {statistics.median(rest) * 1000:.1f} ms"
        )
