"""A free exit for someone who has none: what modules offer without an
account, and adding one (setup, the empty window, Kiwi Fox's first start)."""

from __future__ import annotations

import io

import pytest

from kiwi_proxy import cli, exits, free, paths, secrets

FREE_MODULE_SRC = """
from kiwi_proxy.models import ContainerSpec, Lease, ProviderManifest
from kiwi_proxy.providers.base import ProviderError, TunnelProvider

MANIFEST = ProviderManifest(
    name="freevpn", title="Free VPN", description="a fake free VPN", version="0.0.0",
    image="example.com/t:1", socks_port=1080, auth="none", needs_account=True,
    joins="tunnel",
)
CALLS = []


class Free(TunnelProvider):
    manifest = MANIFEST

    def tunnel_spec(self, ctx, *, lease=None, country=None):
        return ContainerSpec(name=ctx.container_name(lease), image=ctx.image, network=ctx.network)

    def leases(self, ctx):
        return []

    def check_config(self, text):
        if "remote" not in text:
            raise ProviderError("no server in it")
        return "OpenVPN · 1 server"

    def config_server(self, text):
        return ("198.51.100.2", 1194)

    def free_sources(self, ctx):
        return [Lease(id="riseup", label="Riseup VPN (free)", detail="nearest: Paris"),
                Lease(id="riseup:amsterdam", label="Riseup VPN (free), Amsterdam", detail="NL")]

    def source_help(self, ctx, source):
        return "run on donations" if source.startswith("riseup") else None

    def config_from(self, ctx, source):
        CALLS.append(source)
        return "client\\nremote 198.51.100.2 1194\\nSECRET-KEY-MARK\\n"


PROVIDER = Free()
"""


@pytest.fixture
def module():
    mdir = paths.module_dir("freevpn")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(FREE_MODULE_SRC)


def test_offers_name_the_module_its_sources_and_why(module):
    found = free.offers()
    assert [(o.module, o.source) for o in found] == [
        ("freevpn", "riseup"),
        ("freevpn", "riseup:amsterdam"),
    ]
    assert free.suggestion().detail == "nearest: Paris" and found[0].help == "run on donations"


def test_adding_makes_a_vpn_exit_with_its_config_as_a_secret(module):
    ex = free.add(free.suggestion())
    assert ex.name == "Riseup VPN" and ex.endpoint.module == "freevpn"
    assert ex.dns.mode == "resolver" and ex.endpoint.lease == ex.id
    assert "SECRET-KEY-MARK" in secrets.lookup(ex.id, kind="vpnconfig")
    assert "SECRET-KEY-MARK" not in (paths.exit_dir(ex.id) / "exit.json").read_text()
    assert free.add(free.suggestion()).name == "Riseup VPN 2", "names stay unique"


def test_no_module_offers_nothing():
    assert free.offers() == [] and free.suggestion() is None


def test_setup_offers_it_and_adds_only_when_asked(module, monkeypatch, capsys):
    from kiwi_proxy import setup

    monkeypatch.setattr(setup, "run", lambda progress=None: ["images: already present"])
    monkeypatch.setattr("sys.stdin", io.StringIO("n\n"))
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    assert cli.main(["setup"]) == 0
    out = capsys.readouterr().out
    assert "A free exit is offered: Riseup VPN (free), nearest: Paris" in out
    assert "run on donations" in out and exits.list_exits() == []
    assert "kiwi-proxy add free --module freevpn --from riseup" in out
    assert cli.main(["setup", "--add-free"]) == 0
    assert [e.name for e in exits.list_exits()] == ["Riseup VPN"]
    capsys.readouterr()
    assert cli.main(["setup"]) == 0
    assert "free exit" not in capsys.readouterr().out, "offered only to someone with no exit"


def test_the_free_source_also_works_through_add_from(module, capsys):
    assert cli.main(["add", "free", "--module", "freevpn", "--from", "riseup:amsterdam"]) == 0
    assert exits.find_by_name("free").endpoint.module == "freevpn"


TOR_LIKE_SRC = """
from kiwi_proxy.models import ContainerSpec, Lease, ProviderManifest
from kiwi_proxy.providers.base import ContainerProvider

MANIFEST = ProviderManifest(
    name="tor", title="Tor", description="a fake Tor", version="0.0.0",
    image="example.com/tor:1", socks_port=9050, auth="none",
)


class Tor(ContainerProvider):
    manifest = MANIFEST

    def container_spec(self, ctx, *, lease=None, country=None, selection=None):
        return ContainerSpec(name=ctx.container_name(lease), image=ctx.image, network=ctx.network)

    def leases(self, ctx, *, country=None):
        return []

    def free_sources(self, ctx):
        return [Lease(id="tor", label="Tor (free)", detail="any country")]


PROVIDER = Tor()
"""


def test_someone_with_no_free_plugin_is_told_which_to_install():
    hint = free.hint()
    assert "kiwi install kiwi-plugin-vpn" in hint and "kiwi install kiwi-plugin-tor" in hint


def test_a_free_module_without_a_config_file_adds_a_plain_module_exit():
    mdir = paths.module_dir("tor")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(TOR_LIKE_SRC)
    offer = free.suggestion()
    assert (offer.module, offer.source, offer.label) == ("tor", "tor", "Tor (free)")
    ex = free.add(offer)
    assert ex.name == "Tor" and ex.endpoint.module == "tor"
    assert secrets.lookup(ex.id, kind="vpnconfig") is None
    assert "kiwi-plugin-tor" not in (free.hint() or ""), "installed: not named"


def test_setup_names_the_free_plugins_not_installed(module, monkeypatch, capsys):
    from kiwi_proxy import setup

    monkeypatch.setattr(setup, "run", lambda progress=None: [])
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    cli.main(["setup"])
    out = capsys.readouterr().out
    assert "Free exits: kiwi install kiwi-plugin-vpn" in out and "kiwi-plugin-tor" in out
