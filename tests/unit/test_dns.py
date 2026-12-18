from kiwi_proxy import dns

SAMPLE = """
## google

Google DNS

sdns://AgUAAAAAAAAAAAAOZXhhbXBsZS5pbnZhbGlk

## cloudflare

Cloudflare

sdns://AgcAAAAAAAAAAAAHZXhhbXBsZQ
"""


def test_stamp_parser_handles_the_published_format(monkeypatch):
    import urllib.request

    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: _FakeResp(SAMPLE.encode()))
    stamps = dns.fetch_stamps()
    assert set(stamps) == {"google", "cloudflare"}
    assert stamps["google"].startswith("sdns://")


class _FakeResp:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self, n: int = -1) -> bytes:
        out, self._body = (self._body, b"") if n < 0 else (self._body[:n], self._body[n:])
        return out

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_toml_requires_a_cached_stamp(monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", lambda: {})
    try:
        dns.toml_config("google", blocklist="/b", forwarder="127.0.0.1", forwarder_port=1080)
    except RuntimeError as exc:
        assert "dns sync" in str(exc)
    else:
        raise AssertionError("expected a RuntimeError about the missing stamp")


def test_toml_sends_queries_through_the_forwarder(monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", lambda: {"google": "sdns://x"})
    cfg = dns.toml_config(
        "google",
        blocklist="/blocklist/blocked-names.txt",
        forwarder="127.0.0.1",
        forwarder_port=1080,
    )
    assert "proxy = 'socks5://127.0.0.1:1080'" in cfg
    assert "force_tcp = true" in cfg  # SOCKS5 carries no UDP
    assert f"listen_addresses = ['{dns.LISTEN_ADDR}:53']" in cfg
    assert dns.LISTEN_ADDR == "127.0.0.2"  # 127.0.0.1 is pasta's
    assert "blocked_names_file = '/blocklist/blocked-names.txt'" in cfg


def test_several_services_and_the_fastest_answers(monkeypatch):
    stamps = {"quad9-doh-ip4-port443-filter-pri": "sdns://q", "cloudflare": "sdns://c"}
    monkeypatch.setattr(dns, "load_stamps", lambda: stamps)
    cfg = dns.toml_config(
        ["quad9", "cloudflare", "nope"], blocklist="/b", forwarder="127.0.0.1", forwarder_port=1080
    )
    assert "server_names = ['quad9-doh-ip4-port443-filter-pri', 'cloudflare']" in cfg
    assert "lb_strategy = 'first'" in cfg  # always the fastest that answers
    assert "[static.'cloudflare']\nstamp = 'sdns://c'" in cfg
    assert "[static.'quad9-doh-ip4-port443-filter-pri']\nstamp = 'sdns://q'" in cfg


def test_an_exit_that_still_names_mullvad_drops_it():
    """Mullvad discontinued its public DNS on 2 November 2026."""
    from kiwi_proxy.models import DnsConfig

    both = DnsConfig.model_validate({"upstream": "mullvad", "upstreams": ["mullvad", "cloudflare"]})
    assert both.services == ["cloudflare"] and both.upstream == "cloudflare"
    only = DnsConfig.model_validate({"upstream": "mullvad", "upstreams": ["mullvad"]})
    assert only.services == ["quad9"], "asked nothing else: Quad9 instead"
    old = DnsConfig.model_validate({"upstream": "mullvad"})
    assert old.services == ["quad9"]
    assert "mullvad" not in dns.UPSTREAMS and "mullvad" not in dns.SERVICE_ORDER


def test_the_resolver_never_asks_plain_dns_or_waits_for_it(monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", lambda: {"google": "sdns://g"})
    cfg = dns.toml_config(["google"], blocklist="/b", forwarder="127.0.0.1", forwarder_port=1080)
    assert "ignore_system_dns = true" in cfg and "netprobe_timeout = 0" in cfg
    assert "force_tcp = true" in cfg and "proxy = 'socks5://127.0.0.1:1080'" in cfg


def test_without_blocklists_the_resolver_names_no_list(monkeypatch):
    """dnscrypt-proxy exits on a blocked_names_file that is not there, so an exit
    with ad-blocking off did not start."""
    monkeypatch.setattr(dns, "load_stamps", lambda: {"google": "sdns://g"})
    cfg = dns.toml_config(["google"], blocklist=None, forwarder="127.0.0.1", forwarder_port=1)
    assert "blocked_names" not in cfg and "[static.'google']" in cfg
