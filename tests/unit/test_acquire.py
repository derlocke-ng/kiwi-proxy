"""Lending a loopback SOCKS5 port (acquire / relinquish), as Kiwi Hotspot uses
it: nothing is saved in the exit, an exit set up on purpose is left as it is,
nobody's session is restarted, and giving it back undoes only what lending did."""

from __future__ import annotations

import json

import pytest
from test_gateway import FakePodman, remote

from kiwi_proxy import acquire, cli, exits, gateway, paths
from kiwi_proxy.models import Expose


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setattr(gateway.endpoint, "resolve", lambda host: host)
    monkeypatch.setattr(
        gateway.endpoint, "preflight", lambda ep, pw=None: (_ for _ in ()).throw(OSError("off"))
    )
    monkeypatch.setattr(gateway.time, "sleep", lambda s: None)
    return FakePodman(monkeypatch)


@pytest.fixture
def ex(new_exit):
    e = remote(new_exit)
    exits.save(e)
    return exits.load(e.id)


def saved(e):
    return json.loads((paths.exits_dir() / e.id / "exit.json").read_text())


def test_an_exit_with_no_host_port_is_lent_one_for_the_session_only(ex, fake):
    before = saved(ex)
    got = acquire.acquire(ex, "kiwi-hotspot")
    assert got.listener.startswith("127.0.0.1:") and got.temporary and got.ready
    assert got.mode == "sealed"
    gw = fake.containers[paths.gateway_name(ex.id)]
    assert gw["labels"][acquire.LENT_LABEL] == "1"
    assert saved(ex) == before, "nothing written to the exit, so nothing to a snapshot"
    acquire.relinquish(got.handle, "kiwi-hotspot")
    assert paths.gateway_name(ex.id) not in fake.containers, "it started it: it stops it"


def test_an_exit_with_a_loopback_port_of_its_own_is_used_as_it_is(ex, fake):
    ex.expose = Expose(port=1095)
    exits.save(ex)
    gateway.up(ex, keep=True)  # the user keeps it up
    got = acquire.acquire(exits.load(ex.id), "kiwi-hotspot")
    assert got.listener == "127.0.0.1:1095" and not got.temporary
    acquire.relinquish(got.handle, "kiwi-hotspot")
    assert paths.gateway_name(ex.id) in fake.containers, "the user's hold stays"
    assert gateway.held(ex.id)


def test_a_host_port_set_up_differently_on_purpose_is_refused(ex, fake):
    ex.expose = Expose(bind="0.0.0.0", port=1095, username="mesh")
    exits.save(ex)
    with pytest.raises(acquire.AcquireError, match="set up differently"):
        acquire.acquire(exits.load(ex.id), "kiwi-hotspot")
    assert saved(exits.load(ex.id))["expose"]["port"] == 1095


def test_an_exit_someone_is_in_is_not_restarted_for_a_port(ex, fake):
    gw = gateway.up(ex)
    fake.join("kf-br-x", gw.name)
    with pytest.raises(acquire.AcquireError, match="in use.*kf-br-x"):
        acquire.acquire(ex, "kiwi-hotspot")
    assert fake.started.count(gw.name) == 1 and "kf-br-x" in fake.containers


def test_a_browser_joins_a_lent_gateway_and_keeps_it_after_the_lend(ex, fake):
    got = acquire.acquire(ex, "kiwi-hotspot")
    again = gateway.up(ex)  # Kiwi Fox on the same exit, without the host port
    assert again.reused, "the same gateway: a lent port is not other settings"
    fake.join("kf-br-x", again.name)
    acquire.relinquish(got.handle, "kiwi-hotspot")
    assert again.name in fake.containers, "a member keeps it"
    assert "kf-br-x" in fake.containers


def test_acquire_is_idempotent_and_handles_are_per_owner(ex, fake):
    a = acquire.acquire(ex, "kiwi-hotspot")
    b = acquire.acquire(ex, "kiwi-hotspot")
    assert a.handle == b.handle and a.listener == b.listener
    c = acquire.acquire(ex, "other-app")
    assert c.handle != a.handle and c.listener == a.listener, "one gateway, one lent port"
    with pytest.raises(acquire.AcquireError, match="not yours"):
        acquire.relinquish(a.handle, "other-app")
    acquire.relinquish(a.handle, "kiwi-hotspot")
    assert paths.gateway_name(ex.id) in fake.containers, "the other owner still has it"
    acquire.relinquish(c.handle, "other-app")
    assert paths.gateway_name(ex.id) not in fake.containers


def test_relinquish_twice_and_after_a_down_is_fine(ex, fake):
    got = acquire.acquire(ex, "kiwi-hotspot")
    gateway.down(ex.id)
    acquire.relinquish(got.handle, "kiwi-hotspot")
    acquire.relinquish(got.handle, "kiwi-hotspot")


def test_a_renamed_exit_keeps_its_handle(ex, fake):
    got = acquire.acquire(ex, "kiwi-hotspot")
    ex.name = "renamed"
    exits.save(ex)
    assert acquire.acquire(exits.load(ex.id), "kiwi-hotspot").handle == got.handle


def test_reap_and_release_leave_a_lent_gateway_alone(ex, fake):
    got = acquire.acquire(ex, "kiwi-hotspot")
    for c in fake.containers.values():
        if gateway.STARTED_LABEL in c["labels"]:
            c["labels"][gateway.STARTED_LABEL] = "0"
    assert gateway.reap() == []
    assert gateway.release(ex.id) is False
    acquire.relinquish(got.handle, "kiwi-hotspot")


def test_a_port_that_cannot_be_had_is_an_error_and_changes_nothing(ex, fake, monkeypatch):
    def no_port():
        raise OSError("no free port")

    monkeypatch.setattr(acquire, "free_port", no_port)
    with pytest.raises(acquire.AcquireError, match="no free port"):
        acquire.acquire(ex, "kiwi-hotspot")
    assert paths.gateway_name(ex.id) not in fake.containers and not gateway.held(ex.id)


def test_the_cli_answers_in_json(ex, fake, capsys):
    assert cli.main(["acquire", ex.name, "--for", "kiwi-hotspot", "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert set(got) >= {"handle", "exit_id", "listener", "mode", "ready", "temporary"}
    assert cli.main(["relinquish", got["handle"], "--for", "kiwi-hotspot"]) == 0
