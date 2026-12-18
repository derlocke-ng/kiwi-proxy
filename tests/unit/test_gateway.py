"""The gateway lifecycle against a fake podman: specs, reuse, release, reap.

The fake keeps a table of containers so the tests can say who joined whom; the
real namespace behaviour is the leak suite's job (tests/leak).
"""

from __future__ import annotations

import subprocess

import pytest
from test_providers import install_module

from kiwi_proxy import dns, endpoint, exits, gateway, paths, podman, providers
from kiwi_proxy.models import DnsConfig, Endpoint, Expose


class FakePodman:
    def __init__(self, monkeypatch):
        self.containers: dict[str, dict] = {}
        self.secrets: dict[str, str] = {}
        self.started: list[str] = []
        self.removed: list[str] = []
        self.committed: list[tuple[str, str]] = []
        self.fail_commit = False
        self.provider_ip = "10.89.231.7"
        self.image_id = "sha-1"  # what kiwi-proxy/gateway:latest points at now
        self.image_state = "current"  # setup.image_state: current | stale | missing
        m = monkeypatch
        from kiwi_proxy import setup

        m.setattr(podman, "image_id", lambda image: self.image_id)
        m.setattr(podman, "container_image_id", lambda n: self.containers.get(n, {}).get("image"))
        m.setattr(setup, "image_state", lambda image, name: self.image_state)
        m.setattr(podman, "available", lambda: True)
        m.setattr(podman, "is_running", lambda n: self.containers.get(n, {}).get("running", False))
        m.setattr(podman, "exists", lambda n: n in self.containers)
        m.setattr(podman, "labels", lambda n: dict(self.containers.get(n, {}).get("labels", {})))
        m.setattr(podman, "dependents", self.dependents)
        m.setattr(podman, "rm", self.rm)
        m.setattr(podman, "commit", self.commit)
        m.setattr(podman, "start", self.start)
        m.setattr(podman, "logs", lambda n, tail=50: gateway.READY_MARK)
        m.setattr(podman, "secret_set", lambda n, v: self.secrets.__setitem__(n, v))
        m.setattr(podman, "secret_rm", lambda n: self.secrets.pop(n, None))
        m.setattr(podman, "ps", self.ps)
        m.setattr(podman, "network_ensure", lambda name, **k: None)
        m.setattr(
            podman,
            "container_ip",
            lambda n, net: self.provider_ip if n in self.containers else None,
        )
        m.setattr(
            podman, "container_env", lambda n, k: self.containers.get(n, {}).get("env", {}).get(k)
        )
        # What a gateway's readiness file says (see gateway.READY_FILE); a test
        # changes it, or sets it to None for an image from before the file.
        self.ready_text: str | None = "policy=default-drop\nlistener=on\ndns=up\nready=1\n"
        self.ready_after = 0  # readiness reads before it says ready (a slow start)
        m.setattr(podman, "exec_", self.exec_)
        m.setattr(podman, "state", self.state)

    def state(self, name):
        c = self.containers.get(name)
        if c is None:
            return "absent"
        if c.get("state_fails"):
            raise podman.PodmanError("podman inspect timed out (fake)")
        return "running" if c.get("running") else "stopped"

    def exec_(self, name, args, timeout=60):
        if args[:2] == ["cat", gateway.READY_FILE]:
            if self.ready_text is None:
                return subprocess.CompletedProcess(args, 1, stdout="", stderr="No such file")
            if self.ready_after > 0:
                self.ready_after -= 1
                return subprocess.CompletedProcess(
                    args, 0, stdout="policy=default-drop\n", stderr=""
                )
            return subprocess.CompletedProcess(args, 0, stdout=self.ready_text, stderr="")
        return subprocess.CompletedProcess(
            args, 0, stdout='{"ip": "198.51.100.7", "country_iso": "SE"}', stderr=""
        )

    def start(self, spec, **k):
        self.started.append(spec.name)
        self.containers[spec.name] = {
            "image": self.image_id,
            "running": True,
            "labels": dict(spec.labels),
            "env": dict(spec.env),
            "network": spec.network,
            "spec": spec,
        }
        return "cid"

    def rm(self, name, **k):
        if name in self.containers:
            self.removed.append(name)
            del self.containers[name]

    def commit(self, name, image):
        if self.fail_commit:
            raise podman.PodmanError("podman commit failed: no space left on device")
        self.committed.append((name, image))

    def dependents(self, name):
        return [n for n, c in self.containers.items() if c["network"] == f"container:{name}"]

    def join(self, name, gw, *, running=True, labels=None):
        self.containers[name] = {
            "running": running,
            "labels": dict(labels or {}),
            "env": {},
            "network": f"container:{gw}",
        }

    def ps(self, all_=True, *, labels=None):
        out = []
        for name, c in self.containers.items():
            if paths.ROLE_LABEL not in c["labels"]:
                continue
            if labels and any(c["labels"].get(k) != v for k, v in labels.items()):
                continue
            if not all_ and not c["running"]:
                continue
            out.append(
                {
                    "Names": [name],
                    "Labels": c["labels"],
                    "State": "running" if c["running"] else "exited",
                }
            )
        return out


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setattr(gateway.endpoint, "resolve", lambda host: host)
    monkeypatch.setattr(
        gateway.endpoint, "preflight", lambda ep, pw=None: (_ for _ in ()).throw(OSError("offline"))
    )
    return FakePodman(monkeypatch)


def remote(new_exit, **kw):
    return new_exit(dns=DnsConfig(mode="remote"), **kw)


# --------------------------------------------------------------------- specs
def test_spec_stays_on_pasta_for_a_plain_endpoint(new_exit):
    spec = gateway.gateway_spec(new_exit(), "203.0.113.9")
    assert spec.network == "pasta"
    assert spec.image == paths.GATEWAY_IMAGE == "kiwi-proxy/gateway:latest"
    assert spec.env["KF_ENDPOINT_IP"] == "203.0.113.9"
    assert spec.env["KF_ENDPOINT_PORT"] == "1080"
    assert spec.labels[paths.ROLE_LABEL] == "gateway"
    assert spec.labels[paths.EXIT_LABEL] == new_exit().id
    assert spec.publish == [] and "KF_EXPOSE_PORT" not in spec.env


def test_spec_joins_the_bridge_for_a_local_provider(new_exit):
    install_module()
    ex = new_exit(module="faketor", lease="de", port=9050)
    spec = gateway.gateway_spec(
        ex, "10.89.0.7", endpoint_port=9050, network=paths.PROVIDERS_NETWORK
    )
    assert spec.network == paths.PROVIDERS_NETWORK
    assert spec.env["KF_ENDPOINT_PORT"] == "9050"
    assert spec.labels[paths.MODULE_LABEL] == "faketor"
    assert spec.labels[paths.LEASE_LABEL] == "de"


def test_a_consumer_adds_its_own_labels(new_exit):
    # kiwi-fox keeps app=kiwi-fox and kiwi-fox.role=gateway on its gateways, which
    # is what kiwi-pentesting discovers as a fallback.
    spec = gateway.gateway_spec(
        new_exit(), "203.0.113.9", labels={"app": "kiwi-fox", "kiwi-fox.role": "gateway"}
    )
    args = podman.spec_args(spec)
    assert "app=kiwi-fox" in args and "kiwi-fox.role=gateway" in args
    assert f"{paths.ROLE_LABEL}=gateway" in args  # kiwi-proxy's own filter survives
    assert "app=kiwi-proxy" in podman.spec_args(gateway.gateway_spec(new_exit(), "1.2.3.4"))


def test_spec_does_not_grant_net_raw(new_exit):
    spec = gateway.gateway_spec(new_exit(), "203.0.113.9")
    assert spec.cap_add == ["NET_ADMIN", "NET_BIND_SERVICE"]


def test_an_exposed_exit_publishes_the_host_listener(new_exit):
    ex = new_exit(expose=Expose(bind="127.0.0.1", port=1081))
    spec = gateway.gateway_spec(ex, "203.0.113.9")
    assert spec.publish == ["127.0.0.1:1081:1081/tcp"]
    assert spec.env["KF_EXPOSE_PORT"] == str(gateway.EXPOSE_PORT)
    assert "KF_EXPOSE_CREDS_FILE" not in spec.env
    assert "--publish" in podman.spec_args(spec)
    assert spec.labels[paths.EXPOSE_LABEL] == "127.0.0.1:1081"


def test_an_exposed_exit_with_a_user_mounts_its_own_secret(new_exit):
    ex = new_exit(expose=Expose(bind="10.8.0.25", port=1090, username="me", has_password=True))
    spec = gateway.gateway_spec(ex, "203.0.113.9")
    assert spec.publish == ["10.8.0.25:1090:1081/tcp"]
    name = paths.expose_secret_name(ex.id)
    assert (name, f"/run/secrets/{name}") in spec.secrets
    assert spec.env["KF_EXPOSE_CREDS_FILE"] == f"/run/secrets/{name}"
    # the password is never in env
    assert not any("pw" in v for v in spec.env.values())


def test_ipv6_bind_is_bracketed(new_exit):
    spec = gateway.gateway_spec(new_exit(expose=Expose(bind="::1", port=1081)), "1.2.3.4")
    assert spec.publish == ["[::1]:1081:1081/tcp"]


def test_resolver_mode_mounts_its_config(new_exit, monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", lambda: {"google": "sdns://x"})
    ex = new_exit()
    assert gateway.write_resolver_config(ex).exists()
    conf = gateway.write_resolv_conf(ex)
    assert conf.read_text().startswith("nameserver 127.0.0.2")
    spec = gateway.gateway_spec(ex, "203.0.113.9")
    assert any(dst == "/run/kf/dnscrypt-proxy.toml" for _src, dst, _o in spec.volumes)


# --------------------------------------------------------------- credentials
def test_an_exit_on_an_isolation_provider_is_passthrough_by_default():
    install_module()  # faketor: auth="isolation"
    tor = exits.create("anon", Endpoint(host="10.89.231.5", port=9050, module="faketor"))
    assert tor.socks_auth == "passthrough"
    plain = exits.create("work", Endpoint(host="10.64.0.1", port=1080))
    assert plain.socks_auth == "inject"
    forced = exits.create(
        "tb", Endpoint(host="10.64.0.1", port=1080, username="u"), socks_auth="passthrough"
    )
    assert forced.socks_auth == "passthrough"


def test_isolation_provider_gets_a_stable_per_exit_token(new_exit):
    install_module()  # faketor: auth="isolation"
    ex = new_exit(module="faketor", lease="de", port=9050)
    user, password = gateway.credentials(ex, password=None)
    # the same token kiwi-fox minted, because kiwi-fox's exit id is the profile id
    assert user == f"kf-{ex.id[:16]}"
    assert password == ex.id


def test_plain_endpoint_credentials_are_whatever_the_user_gave(new_exit, fake):
    ex = new_exit()
    ex.endpoint.username = "u"
    gateway.write_credentials(ex, "topsecret")
    assert fake.secrets[paths.creds_secret_name(ex.id)] == "u\ntopsecret\n"


def test_expose_user_without_a_password_is_refused(new_exit, fake):
    ex = new_exit(expose=Expose(port=1081, username="me"))
    with pytest.raises(gateway.GatewayError, match="no password"):
        gateway.write_expose_credentials(ex)


# ------------------------------------------------------------------ lifecycle
def test_measuring_asks_the_next_service_when_one_refuses(new_exit, fake, monkeypatch):
    asked = []

    def exec_(name, args, timeout=60):
        asked.append(args[1])
        if len(asked) == 1:  # ifconfig.co answers a hosting exit with an empty 429
            return subprocess.CompletedProcess(
                args,
                1,
                stdout="",
                stderr="kf-exitinfo: https://ifconfig.co/json: HTTP/1.1 429 (0 bytes)",
            )
        return subprocess.CompletedProcess(
            args,
            0,
            stdout='{"ip": "148.251.177.170", "country": "DE", "org": "AS24940"}',
            stderr="",
        )

    monkeypatch.setattr(podman, "exec_", exec_)
    info = gateway.measure_exit("kf-gw-x")
    assert (info.ip, info.country) == ("148.251.177.170", "DE")
    assert asked == ["https://ifconfig.co/json", "https://ipinfo.io/json"]


def test_measuring_reports_every_refusal(fake, monkeypatch):
    monkeypatch.setattr(
        podman,
        "exec_",
        lambda n, args, timeout=60: subprocess.CompletedProcess(args, 0, stdout="", stderr=""),
    )
    with pytest.raises(gateway.GatewayError) as info:
        gateway.measure_exit("kf-gw-x")
    assert str(info.value).count("unparseable") == 3 and "am.i.mullvad.net" in str(info.value)
    with pytest.raises(gateway.GatewayError) as info:
        gateway.measure_exit("kf-gw-x", "http://only.example/json")
    assert "only.example" in str(info.value) and str(info.value).count("unparseable") == 1


def test_up_starts_a_gateway_and_measures_through_it(new_exit, fake):
    ex = remote(new_exit)
    gw = gateway.up(ex)
    assert fake.started == [paths.gateway_name(ex.id)]
    assert gw.name == paths.gateway_name(ex.id)
    assert gw.network == f"container:{gw.name}"
    assert gw.forwarder == "127.0.0.1:1080"
    assert gw.resolver is None  # remote DNS mode
    assert gw.info and gw.info.ip == "198.51.100.7"  # measured inside, the host was offline
    assert not gw.reused


def test_a_second_consumer_reuses_the_running_gateway(new_exit, fake):
    # A browser and a pentest tool on one identity share one namespace and one exit.
    ex = remote(new_exit)
    gateway.up(ex)
    fake.join("kf-br-x", paths.gateway_name(ex.id))
    again = gateway.up(ex)
    assert again.reused
    assert fake.started == [paths.gateway_name(ex.id)]
    assert "kf-br-x" in fake.containers  # nobody was kicked out


def test_a_gateway_on_an_older_image_says_so_and_keeps_running(new_exit, fake):
    """An update rebuilt the gateway image while a gateway ran on the old one:
    its users keep their session, and the reuse says a restart takes the new
    image. Nothing restarts by itself."""
    ex = remote(new_exit)
    gateway.up(ex)
    assert not gateway.image_pending(paths.gateway_name(ex.id))
    assert not any("image" in n for n in gateway.up(ex).notes)
    fake.image_id = "sha-2"  # rebuilt
    again = gateway.up(ex)
    assert again.reused and fake.started == [paths.gateway_name(ex.id)]
    assert gateway.image_pending(paths.gateway_name(ex.id))
    assert any(n == gateway.IMAGE_PENDING for n in again.notes)


def test_sources_newer_than_the_image_also_count_as_pending(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    fake.image_state = "stale"  # an update installed, the image not yet rebuilt
    assert gateway.image_pending(paths.gateway_name(ex.id))


def test_a_restart_takes_the_current_image(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    fake.image_id = "sha-2"
    gateway.down(ex.id)
    gw = gateway.up(ex)
    assert not gw.reused and not gateway.image_pending(paths.gateway_name(ex.id))
    assert fake.containers[paths.gateway_name(ex.id)]["image"] == "sha-2"


def test_no_answer_about_images_is_not_a_pending_update(new_exit, fake, monkeypatch):
    ex = remote(new_exit)
    gateway.up(ex)
    monkeypatch.setattr(podman, "container_image_id", lambda n: None)
    assert not gateway.image_pending(paths.gateway_name(ex.id))


def test_changed_settings_replace_an_idle_gateway(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    ex.endpoint.port = 2080
    gw = gateway.up(ex)
    assert not gw.reused
    assert fake.started == [gw.name, gw.name]


def test_changed_settings_never_pull_the_rug_from_a_member(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    fake.join("kp-sqlmap", paths.gateway_name(ex.id))
    ex.endpoint.port = 2080
    with pytest.raises(gateway.GatewayError, match="in use"):
        gateway.up(ex)
    gw = gateway.up(ex, replace=True)
    assert "kp-sqlmap" not in fake.containers  # replacing removes who joined
    assert fake.containers[gw.name]["env"]["KF_ENDPOINT_PORT"] == "2080"


def test_replace_restarts_even_with_matching_settings(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    gateway.up(ex, replace=True)
    assert len(fake.started) == 2


def test_stale_members_are_removed_before_the_gateway_is_replaced(new_exit, fake):
    # podman refuses to replace a container others joined, even stopped ones.
    ex = remote(new_exit)
    fake.join("kf-br-old", paths.gateway_name(ex.id), running=False)
    gateway.up(ex)
    assert "kf-br-old" not in fake.containers


def test_release_keeps_a_gateway_someone_still_uses(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    name = paths.gateway_name(ex.id)
    fake.join("kf-br-x", name)
    fake.join("kp-tool", name)
    assert gateway.release(ex.id, ignore=("kf-br-x",)) is False  # the tool still runs
    assert name in fake.containers
    del fake.containers["kp-tool"]
    assert gateway.release(ex.id, ignore=("kf-br-x",)) is True
    assert name not in fake.containers
    assert paths.creds_secret_name(ex.id) not in fake.secrets


def test_a_held_exit_survives_release(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex, keep=True)  # `kiwi-proxy up`
    assert gateway.release(ex.id) is False
    gateway.down(ex.id)  # `kiwi-proxy down`
    assert not gateway.held(ex.id)
    assert paths.gateway_name(ex.id) not in fake.containers


def test_probe_brings_a_down_exit_up_measures_and_takes_it_down(new_exit, fake):
    ex = remote(new_exit)
    exits.save(ex)
    info = gateway.probe(ex)
    assert info.ip == "198.51.100.7"  # measured through the gateway it brought up
    assert paths.gateway_name(ex.id) not in fake.containers  # and took down again
    assert exits.load(ex.id).last_exit.ip == "198.51.100.7"  # recorded on the exit


def test_probe_leaves_a_running_exit_running(new_exit, fake):
    ex = remote(new_exit)
    exits.save(ex)
    gateway.up(ex, measure=False)
    gateway.probe(ex)
    assert paths.gateway_name(ex.id) in fake.containers


def test_provider_alive_says_when_a_tunnel_gave_up(new_exit, fake):
    install_module()
    ex = remote(new_exit, module="faketor", lease="de", port=9050)
    gateway.up(ex, measure=False)
    assert gateway.provider_alive(ex) is True
    fake.rm(paths.provider_container_name("faketor", "de"))  # the node died
    assert gateway.provider_alive(ex) is False
    assert gateway.provider_alive(remote(new_exit)) is None  # a plain endpoint


def test_heal_restarts_a_dead_provider_behind_its_gateway(new_exit, fake):
    install_module()
    ex = remote(new_exit, module="faketor", lease="de", port=9050)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    prov = paths.provider_container_name("faketor", "de")
    fake.rm(prov)  # the node failed closed and exited
    assert gateway.provider_alive(ex) is False
    assert gateway.heal() == [gw.name]
    assert prov in fake.containers and gw.name in fake.containers  # back, gateway kept
    assert fake.started.count(prov) == 2
    assert gateway.heal() == []  # nothing to do when all is well


def test_heal_tears_the_gateway_down_when_the_provider_moves(new_exit, fake):
    install_module()
    ex = remote(new_exit, module="faketor", lease="de", port=9050)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    fake.rm(paths.provider_container_name("faketor", "de"))
    fake.provider_ip = "10.89.231.99"  # it would come back elsewhere
    healed = gateway.heal()
    assert healed and "torn down" in healed[0]
    assert gw.name not in fake.containers


def test_exit_logs_cover_the_provider_and_the_gateway(new_exit, fake, monkeypatch):
    install_module()
    ex = remote(new_exit, module="faketor", lease="de", port=9050)
    gateway.up(ex, measure=False)
    monkeypatch.setattr(podman, "logs", lambda n, tail=200: f"log of {n}")
    entries = gateway.exit_logs(ex, lines=50)
    names = [n for n, _ in entries]
    assert paths.provider_container_name("faketor", "de") in names
    assert paths.gateway_name(ex.id) in names
    assert all(text == f"log of {name}" for name, text in entries)


def test_exit_logs_are_empty_when_nothing_runs(new_exit, fake):
    assert gateway.exit_logs(remote(new_exit)) == []  # a plain endpoint, not up


def test_down_removes_members_first(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    fake.join("kf-br-x", paths.gateway_name(ex.id))
    gateway.down(ex.id)
    assert fake.removed[0] == "kf-br-x"
    assert fake.committed == []  # a browser asked for nothing


def test_down_keeps_a_member_that_asked_for_it(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    gw = paths.gateway_name(ex.id)
    fake.join("kc-box-1", gw, labels={paths.SNAPSHOT_LABEL: "localhost/kc/box-1:latest"})
    fake.join("kf-br-x", gw)
    gateway.down(ex.id)
    assert fake.committed == [("kc-box-1", "localhost/kc/box-1:latest")]
    assert {"kc-box-1", "kf-br-x", gw} <= set(fake.removed)


def test_a_member_whose_snapshot_failed_is_left_in_place(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    gw = paths.gateway_name(ex.id)
    fake.join("kc-box-1", gw, labels={paths.SNAPSHOT_LABEL: "localhost/kc/box-1:latest"})
    fake.fail_commit = True
    with pytest.raises(gateway.GatewayError, match="kept as .* left in place"):
        gateway.down(ex.id)
    assert "kc-box-1" in fake.containers
    assert gw in fake.containers  # podman could not remove it with a member inside anyway


def test_replacing_a_gateway_keeps_such_a_member_too(new_exit, fake):
    ex = remote(new_exit)
    gateway.up(ex)
    fake.join(
        "kc-box-1", paths.gateway_name(ex.id), labels={paths.SNAPSHOT_LABEL: "localhost/kc/b:1"}
    )
    ex.endpoint.port = 2080  # other settings: the gateway is replaced
    gateway.up(ex, replace=True)
    assert fake.committed == [("kc-box-1", "localhost/kc/b:1")]
    assert "kc-box-1" not in fake.containers


def test_reap_does_not_take_a_failed_listing_for_an_empty_gateway(new_exit, fake, monkeypatch):
    ex = remote(new_exit)
    gateway.up(ex)
    fake.join("kc-box-1", paths.gateway_name(ex.id))

    def broken(name):
        raise podman.PodmanError("podman ps --all --quiet --no-trunc failed: timed out")

    monkeypatch.setattr(podman, "dependents", broken)
    _age(fake)
    assert gateway.reap() == [], "not known is not unused: that gateway is skipped"
    assert paths.gateway_name(ex.id) in fake.containers
    assert "kc-box-1" in fake.containers


# ------------------------------------------------------------------ providers
def test_up_brings_the_provider_up_and_pins_its_address(new_exit, fake):
    install_module()
    ex = remote(new_exit, module="faketor", lease="de", port=9050)
    gw = gateway.up(ex, measure=False)
    prov = paths.provider_container_name("faketor", "de")
    assert fake.started == [prov, gw.name]
    spec = fake.containers[gw.name]["spec"]
    assert spec.network == paths.PROVIDERS_NETWORK
    assert spec.env["KF_ENDPOINT_IP"] == fake.provider_ip


def test_the_provider_stays_while_another_gateway_uses_it(new_exit, fake):
    install_module()
    a = remote(new_exit, module="faketor", lease="de", port=9050)
    b = a.model_copy(update={"id": "bbbbbbbb-0000-0000-0000-000000000000", "name": "b"})
    gateway.up(a, measure=False)
    gateway.up(b, measure=False)
    prov = paths.provider_container_name("faketor", "de")
    gateway.down(a.id)
    assert prov in fake.containers  # b still exits through it
    gateway.down(b.id)
    assert prov not in fake.containers


def test_down_releases_the_provider_when_the_gateway_never_came_up(new_exit, fake):
    # The provider started, the gateway did not (podman refused, the user hit
    # Ctrl-C): no labels to read the module from, so the exit record says it.
    install_module()
    ex = remote(new_exit, module="faketor", lease="de", port=9050)
    exits.save(ex)  # the record is all down() has to go by
    prov_name = paths.provider_container_name("faketor", "de")
    prov, manifest = providers.load("faketor")
    ctx = providers.context_for("faketor", manifest)
    fake.start(prov.container_spec(ctx, lease="de"))
    assert prov_name in fake.containers and paths.gateway_name(ex.id) not in fake.containers
    gateway.down(ex.id)
    assert prov_name not in fake.containers


def test_down_leaves_a_provider_another_gateway_still_uses(new_exit, fake):
    install_module()
    a = remote(new_exit, module="faketor", lease="de", port=9050)
    b = a.model_copy(update={"id": "bbbbbbbb-0000-0000-0000-000000000000", "name": "b"})
    gateway.up(b, measure=False)  # b is up and exits through the provider
    gateway.down(a.id)  # a never came up; its provider is b's too
    assert paths.provider_container_name("faketor", "de") in fake.containers


def test_reconcile_fails_closed_on_a_drifted_provider(new_exit, fake):
    install_module()
    ex = remote(new_exit, module="faketor", lease="de", port=9050)
    gw = gateway.up(ex, measure=False)
    assert gateway.reconcile() == []
    fake.provider_ip = "10.89.231.99"  # the provider came back elsewhere
    assert gateway.reconcile() == [gw.name]
    assert gw.name not in fake.containers


def test_reconcile_ignores_plain_endpoints(new_exit, fake):
    gateway.up(remote(new_exit))
    fake.provider_ip = "10.89.231.99"
    assert gateway.reconcile() == []


def test_reap_tears_down_only_what_nobody_uses(new_exit, fake):
    idle = remote(new_exit)
    used = idle.model_copy(update={"id": "cccccccc-0000-0000-0000-000000000000", "name": "used"})
    kept = idle.model_copy(update={"id": "dddddddd-0000-0000-0000-000000000000", "name": "kept"})
    shown = idle.model_copy(
        update={
            "id": "eeeeeeee-0000-0000-0000-000000000000",
            "name": "shown",
            "expose": Expose(port=1081),
        }
    )
    for ex in (idle, used, shown):
        gateway.up(ex)
    gateway.up(kept, keep=True)
    fake.join("kf-br-x", paths.gateway_name(used.id))
    _age(fake)
    assert gateway.reap() == [paths.gateway_name(idle.id)]


def _age(fake, seconds=gateway.REAP_GRACE + 1):
    """Make every gateway look started `seconds` ago."""
    import time

    for c in fake.containers.values():
        if gateway.STARTED_LABEL in c["labels"]:
            c["labels"][gateway.STARTED_LABEL] = str(int(time.time() - seconds))


def test_reap_leaves_a_gateway_just_started_for_its_consumer(new_exit, fake):
    """A browser is between `up` and joining: the gateway has no member yet."""
    ex = remote(new_exit)
    gateway.up(ex)
    assert gateway.reap() == []
    _age(fake)
    assert gateway.reap() == [paths.gateway_name(ex.id)]


def test_running_lists_gateways_from_every_app(new_exit, fake):
    gateway.up(remote(new_exit), labels={"app": "kiwi-fox"})
    rows = gateway.running()
    assert rows and rows[0]["app"] == "kiwi-fox" and rows[0]["state"] == "running"


def test_dependents_parses_podman_inspect(monkeypatch):
    calls = []

    def run(args, **k):
        calls.append(args)
        if args[:2] == ["inspect", "gw"]:
            return subprocess.CompletedProcess(args, 0, stdout="abc123\n", stderr="")
        if args[0] == "ps":
            return subprocess.CompletedProcess(args, 0, stdout="abc123\nd1\nd2\n", stderr="")
        return subprocess.CompletedProcess(
            args,
            0,
            stdout="/gw\tpasta\n/kf-br-x\tcontainer:abc123\n/tool\tcontainer:gw\n",
            stderr="",
        )

    monkeypatch.setattr(podman, "exists", lambda n: True)
    monkeypatch.setattr(podman, "_run", run)
    assert podman.dependents("gw") == ["kf-br-x", "tool"]


def test_providers_manage_only_installed_modules():
    assert providers.manages("faketor") is False
    install_module()
    assert providers.manages("faketor") is True


# ------------------------------------------------------------- Tor Browser
def test_inject_is_the_default_and_leaves_env_alone(new_exit):
    assert "KF_SOCKS_AUTH" not in gateway.gateway_spec(new_exit(), "1.2.3.4").env


def test_passthrough_reaches_the_forwarder(new_exit):
    spec = gateway.gateway_spec(new_exit(socks_auth="passthrough"), "1.2.3.4")
    assert spec.env["KF_SOCKS_AUTH"] == "passthrough"


def test_passthrough_on_tor_brings_its_token(new_exit, fake):
    install_module()  # faketor: auth="isolation"
    ex = remote(new_exit, module="faketor", lease="de", port=9050, socks_auth="passthrough")
    gateway.up(ex, measure=False)
    assert fake.secrets[paths.creds_secret_name(ex.id)].startswith(f"kf-{ex.id[:16]}\n")


def test_passthrough_without_a_token_is_refused_up_front(new_exit, fake):
    with pytest.raises(gateway.GatewayError, match="passthrough needs"):
        gateway.up(remote(new_exit, socks_auth="passthrough"))


def test_a_headless_up_reuses_a_gateway_a_consumer_labelled(new_exit, fake):
    # kiwi-fox brings the exit up with its labels; `kiwi-proxy up` of the same exit
    # (no labels) while the browser runs must reuse it, not call it "in use".
    ex = remote(new_exit)
    gateway.up(ex, labels={"app": "kiwi-fox", "kiwi-fox.profile": ex.id})
    fake.join("kf-br-x", paths.gateway_name(ex.id))
    again = gateway.up(ex, keep=True)
    assert again.reused and "kf-br-x" in fake.containers
    assert fake.containers[again.name]["labels"]["app"] == "kiwi-fox"


def test_down_without_podman_only_forgets_the_hold(new_exit, monkeypatch):
    monkeypatch.setattr(podman, "available", lambda: False)
    gateway.hold(new_exit().id)
    gateway.down(new_exit().id)  # must not try to run podman
    assert not gateway.held(new_exit().id)


# ------------------------------------------------------------------ ad-block
def test_exits_with_different_lists_get_their_own_merged_file(new_exit, monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", lambda: {"google": "sdns://x"})
    d = paths.blocklists_dir()
    d.mkdir(parents=True, exist_ok=True)
    (d / "oisd-big.txt").write_text("big.example\n")
    (d / "oisd-nsfw.txt").write_text("nsfw.example\n")
    a = new_exit()
    b = new_exit(dns=DnsConfig(blocklists=["oisd-big", "oisd-nsfw"]))
    gateway.prepare_dns(a)
    gateway.prepare_dns(b)
    assert (d / "blocked-names.txt").read_text() == "big.example\n"  # the default keeps its name
    both = d / "blocked-names-oisd-big+oisd-nsfw.txt"
    assert both.read_text() == "big.example\nnsfw.example\n"
    assert gateway.blocklist_in_gateway(b) == f"/blocklist/{both.name}"


def test_the_forwarder_blocks_too_in_resolver_mode(new_exit):
    spec = gateway.gateway_spec(new_exit(), "1.2.3.4")
    assert spec.env["KF_BLOCKLIST"] == "/blocklist/blocked-names.txt"


def test_the_forwarder_blocks_in_remote_mode_too(new_exit):
    # A remote-DNS client (every browser in remote mode, Tor Browser included) hands
    # the forwarder every name, so the list applies there whatever the DNS mode; only
    # the resolver and its config are absent.
    spec = gateway.gateway_spec(new_exit(dns=DnsConfig(mode="remote")), "1.2.3.4")
    assert spec.env["KF_BLOCKLIST"] == "/blocklist/blocked-names.txt"
    assert spec.env["KF_DNS_MODE"] == "remote"
    assert any(dst == "/blocklist" for _src, dst, _opt in spec.volumes)
    assert not any(dst == "/run/kf/dnscrypt-proxy.toml" for _src, dst, _opt in spec.volumes)


def test_no_name_filtering_without_lists(new_exit):
    spec = gateway.gateway_spec(new_exit(dns=DnsConfig(blocklists=[])), "1.2.3.4")
    assert "KF_BLOCKLIST" not in spec.env
    assert not any(dst == "/blocklist" for _src, dst, _opt in spec.volumes)


def test_dns_update_refreshes_every_exits_lists(monkeypatch, capsys):
    from kiwi_proxy import cli, exits
    from kiwi_proxy.models import Endpoint

    exits.create("a", Endpoint(host="h", port=1))
    exits.create("b", Endpoint(host="h", port=2), dns=DnsConfig(blocklists=["oisd-small"]))
    fetched = []

    def fetch(name):
        fetched.append(name)
        path = paths.blocklists_dir() / f"{name}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{name}.example\n")
        return path

    monkeypatch.setattr(dns, "fetch_blocklist", fetch)
    assert cli.main(["dns", "update"]) == 0
    assert sorted(fetched) == ["oisd-big", "oisd-small"]
    assert (paths.blocklists_dir() / "blocked-names.txt").exists()
    assert (paths.blocklists_dir() / "blocked-names-oisd-small.txt").exists()


# ------------------------------------------------- tunnel exits (a VPN, gluetun)
@pytest.fixture
def stamps(monkeypatch):
    monkeypatch.setattr(dns, "load_stamps", lambda: {"google": "sdns://x"})


def install_vpn_module(name="fakevpn"):
    from test_providers import TUNNEL_MODULE_SRC

    src = TUNNEL_MODULE_SRC.replace('name="faketun"', f'name="{name}"').replace(
        "needs_account=True,", 'needs_account=True,\n    joins="tunnel",'
    )
    mdir = paths.module_dir(name)
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(src)


def test_a_vpn_exit_joins_its_namespace_holder_with_no_adapter(new_exit, fake, stamps):
    install_vpn_module()
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    tunnel = paths.provider_container_name("fakevpn", "x1")
    holder = paths.provider_container_name("fakevpn-ns", "x1")
    spec = fake.containers[gw.name]
    assert spec["network"] == f"container:{holder}", "the holder's namespace, not the tunnel's"
    assert fake.containers[tunnel]["network"] == f"container:{holder}"
    hspec = fake.containers[holder]["spec"]
    assert hspec.entrypoint == "sleep" and hspec.args == ["infinity"] and hspec.cap_add == []
    assert hspec.ip == paths.provider_static_ip("fakevpn", "x1")
    assert spec["env"]["KF_UPSTREAM"] == "direct"
    assert "KF_ENDPOINT_IP" not in spec["env"]
    assert fake.started == [holder, tunnel, gw.name]  # no SOCKS5 adapter
    assert gateway.is_tunnel(ex) and gateway.tunnel_of(ex) == tunnel
    assert gateway.holder_of(ex) == holder


def test_a_vpn_exit_resolves_names_itself(new_exit, fake):
    install_vpn_module()
    with pytest.raises(gateway.GatewayError, match="resolves names itself"):
        gateway.up(remote(new_exit, module="fakevpn", lease="x1", port=0), measure=False)


def test_a_vpn_exits_host_port_is_on_its_holder_not_its_gateway(new_exit, fake, stamps):
    install_vpn_module()
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    ex.expose = Expose(port=1091)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    spec = fake.containers[gw.name]["spec"]
    assert spec.env["KF_EXPOSE_PORT"] == "1081" and spec.publish == []  # podman: the owner's
    assert gateway.expose_publish(ex) == "127.0.0.1:1091:1081/tcp"
    holder = paths.provider_container_name("fakevpn-ns", "x1")
    fake.containers[holder]["labels"][paths.EXPOSE_LABEL] = "127.0.0.1:1091"
    assert gateway.up(ex, measure=False).reused  # the same port: nothing restarts
    ex.expose = Expose(port=1092)
    exits.save(ex)
    again = gateway.up(ex, measure=False)
    assert any("started again for the host SOCKS5 port" in n for n in again.notes)
    assert fake.started.count(holder) == 2


def test_a_dead_tunnel_comes_back_into_its_namespace_and_members_stay(new_exit, fake, stamps):
    install_vpn_module()
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    fake.join("kf-br-member", gw.name)
    tunnel = paths.provider_container_name("fakevpn", "x1")
    fake.containers[tunnel]["running"] = False  # gluetun went away; the holder did not
    assert gateway.heal() == [f"{gw.name}: the VPN tunnel came back"]
    assert "kf-br-member" in fake.containers and fake.containers[gw.name]["running"]
    assert fake.started.count(tunnel) == 2 and fake.started.count(gw.name) == 1


def test_a_start_with_a_dead_tunnel_brings_it_back_under_the_same_gateway(new_exit, fake, stamps):
    install_vpn_module()
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    fake.join("kf-br-member", gw.name)
    tunnel = paths.provider_container_name("fakevpn", "x1")
    fake.containers[tunnel]["running"] = False
    gateway.up(ex, measure=False)
    assert "kf-br-member" in fake.containers, "its namespace lives on in the holder"
    assert fake.started.count(tunnel) == 2


def test_a_gateway_whose_holder_is_gone_is_started_over(new_exit, fake, stamps):
    install_vpn_module()
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    fake.join("kf-br-member", gw.name)
    holder = paths.provider_container_name("fakevpn-ns", "x1")
    fake.containers[holder]["running"] = False  # the namespace itself is gone
    again = gateway.up(ex, measure=False)
    assert "kf-br-member" not in fake.containers  # no route left: removed
    assert fake.started.count(holder) == 2 and fake.started.count(gw.name) == 2
    assert any("tunnel had ended" in n for n in again.notes)


def test_heal_takes_down_a_vpn_exit_from_before_holders(new_exit, fake, stamps):
    """Started before 0.31: the gateway joined the tunnel itself, whose namespace
    is gone with it; failing closed is all there is."""
    install_vpn_module()
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    fake.rm(paths.provider_container_name("fakevpn", "x1"))
    fake.rm(paths.provider_container_name("fakevpn-ns", "x1"))
    assert gateway.heal() == [f"{gw.name}: the VPN tunnel ended; taken down"]
    assert gw.name not in fake.containers


def _due_module(due: bool):
    install_vpn_module()
    f = paths.module_dir("fakevpn") / "provider.py"
    f.write_text(
        f.read_text().replace(
            "    def leases(self, ctx):",
            "    def tunnel_due(self, ctx, lease):\n"
            f"        return {'"its certificate ends soon"' if due else 'None'}\n\n"
            "    def leases(self, ctx):",
        )
    )


def test_maintain_starts_a_due_tunnel_again_under_the_same_gateway(new_exit, fake, stamps):
    _due_module(True)
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    fake.join("kf-br-member", gw.name)
    tunnel = paths.provider_container_name("fakevpn", "x1")
    assert gateway.maintain() == ["work: its certificate ends soon; tunnel started again, renewed"]
    assert fake.started.count(tunnel) == 2 and fake.started.count(gw.name) == 1
    assert "kf-br-member" in fake.containers


def test_maintain_leaves_a_tunnel_that_is_not_due(new_exit, fake, stamps):
    _due_module(False)
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gateway.up(ex, measure=False)
    assert gateway.maintain() == []
    assert fake.started.count(paths.provider_container_name("fakevpn", "x1")) == 1


def test_maintain_only_reports_an_exit_from_before_holders(new_exit, fake, stamps):
    _due_module(True)
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gateway.up(ex, measure=False)
    fake.containers[paths.provider_container_name("fakevpn-ns", "x1")]["running"] = False
    assert "restart the exit to renew it" in gateway.maintain()[0]


def test_down_removes_the_holder_last(new_exit, fake, stamps):
    install_vpn_module()
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gateway.up(ex, measure=False)
    gateway.down(ex.id)
    assert not [n for n in fake.containers if n.startswith("kf-prov-fakevpn")]


def test_a_direct_exit_has_no_proxy_but_kiwis_resolver_and_lists(monkeypatch):
    from kiwi_proxy import endpoint, exits, gateway
    from kiwi_proxy.models import DnsConfig

    ep, password = endpoint.parse("direct")
    assert ep.direct and password is None and ep.label.startswith("direct")
    assert not endpoint.parse("socks5://h:1080")[0].direct
    ex = exits.create("home", ep, dns=DnsConfig(mode="resolver", blocklists=["oisd-big"]))
    assert exits.load(ex.id).endpoint.direct  # survives the store
    plan = gateway.plan(ex)  # nothing is dialled or resolved
    assert (plan.ip, plan.port, plan.network) == ("", 0, "pasta")
    spec = gateway.gateway_spec(ex, plan.ip, endpoint_port=plan.port, network=plan.network)
    assert spec.env["KF_UPSTREAM"] == "direct" and spec.env["KF_OPEN"] == "1"
    assert "KF_ENDPOINT_IP" not in spec.env and spec.network == "pasta"
    assert spec.env["KF_BLOCKLIST"]  # the lists still apply
    assert gateway.is_tunnel(ex)  # members get TCP and UDP: no tun2socks for a box
    assert gateway.tunnel_of(ex) is None and gateway.tunnel_passes(ex) is None
    ex.dns.mode = "remote"
    monkeypatch.setattr(gateway.podman, "available", lambda: True)
    with pytest.raises(gateway.GatewayError, match="direct exit resolves names itself"):
        gateway.up(ex)


def test_show_says_when_a_newer_gateway_image_waits(new_exit, fake, capsys):
    from kiwi_proxy import cli, exits

    ex = remote(new_exit)
    exits.save(ex)
    gateway.up(ex)
    fake.image_id = "sha-2"
    assert cli.main(["show", ex.name]) == 0
    assert "older than the current gateway image" in capsys.readouterr().out


# ------------------------------------------------------------------ readiness (G1)
@pytest.fixture
def quick(monkeypatch):
    """Readiness deadlines in tenths of a second, so a test that waits for one
    does not wait a minute."""
    monkeypatch.setattr(gateway, "READY_TIMEOUT", 0.6)
    monkeypatch.setattr(gateway.time, "sleep", lambda s: None)


def test_a_slow_start_is_waited_for(new_exit, fake, quick):
    ex = remote(new_exit)
    fake.ready_after = 3  # three reads say only "policy=…"
    gw = gateway.up(ex)
    assert not gw.reused and fake.containers[gw.name]["running"]


def test_a_start_that_never_gets_ready_is_an_error_and_is_removed(
    new_exit, fake, quick, monkeypatch
):
    ex = remote(new_exit)
    fake.ready_text = "policy=default-drop\nlistener=on\n"  # never ready
    ticks = iter(range(10_000))
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(ticks))
    with pytest.raises(gateway.GatewayError, match="did not get ready.*policy=default-drop"):
        gateway.up(ex)
    assert paths.gateway_name(ex.id) not in fake.containers, "no consumer can join it"


def test_a_resolver_that_does_not_answer_is_said_and_the_gateway_not_kept(new_exit, fake, quick):
    ex = remote(new_exit)
    fake.ready_text = "policy=default-drop\nlistener=on\ndns=failed\n"
    with pytest.raises(gateway.GatewayError, match="resolver did not answer"):
        gateway.up(ex)
    assert paths.gateway_name(ex.id) not in fake.containers


def test_remote_dns_needs_no_resolver(new_exit, fake, quick):
    ex = remote(new_exit)
    fake.ready_text = "policy=default-drop\nlistener=on\ndns=remote\nready=1\n"
    assert gateway.readiness(gateway.up(ex).name).state == "ready"


def test_a_gateway_from_an_image_before_the_file_still_counts_by_its_line(new_exit, fake, quick):
    ex = remote(new_exit)
    fake.ready_text = None  # no /tmp/kf-ready: the log's ready line, as before
    gw = gateway.up(ex)
    assert gateway.readiness(gw.name).state == "ready"


def test_reuse_checks_readiness_and_starts_over_a_broken_idle_gateway(new_exit, fake, quick):
    ex = remote(new_exit)
    gateway.up(ex)
    fake.ready_text = "policy=default-drop\nlistener=on\ndns=failed\n"  # the resolver died
    with pytest.raises(gateway.GatewayError, match="resolver did not answer"):
        gateway.up(ex)  # started over, and the new one fails the same way: said, not reused
    fake.ready_text = "policy=default-drop\nlistener=on\ndns=up\nready=1\n"
    again = gateway.up(ex)
    assert not again.reused


def test_a_broken_gateway_someone_is_in_is_not_started_over_under_them(new_exit, fake, quick):
    ex = remote(new_exit)
    gw = gateway.up(ex)
    fake.join("kf-br-x", gw.name)
    fake.ready_text = "policy=default-drop\nlistener=on\ndns=failed\n"
    with pytest.raises(gateway.GatewayError, match="not working.*in use \\(kf-br-x\\)"):
        gateway.up(ex)
    assert "kf-br-x" in fake.containers and fake.started.count(gw.name) == 1


def test_readiness_that_cannot_be_read_never_tears_down(new_exit, fake, quick, monkeypatch):
    ex = remote(new_exit)
    gw = gateway.up(ex)
    fake.join("kf-br-x", gw.name)
    fake.containers["kf-br-x"]["state_fails"] = True  # podman does not answer about it
    with pytest.raises(podman.PodmanError):
        gateway.release(ex.id)
    assert gw.name in fake.containers and "kf-br-x" in fake.containers
    fake.containers["kf-br-x"]["state_fails"] = False
    fake.ready_text = None
    monkeypatch.setattr(podman, "logs", lambda n, tail=50: "")  # no ready line either
    again = gateway.up(ex)
    assert again.reused and gateway.READINESS_UNKNOWN in again.notes


def test_two_callers_at_once_start_one_gateway(new_exit, fake, quick):
    import threading

    ex = remote(new_exit)
    results, errors = [], []

    def call():
        try:
            results.append(gateway.up(ex))
        except Exception as exc:  # noqa: BLE001 - collected for the assert
            errors.append(exc)

    threads = [threading.Thread(target=call) for _ in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert not errors and fake.started.count(paths.gateway_name(ex.id)) == 1
    assert sorted(r.reused for r in results) == [False, True, True, True]


def test_a_failed_start_releases_only_a_provider_it_started(new_exit, fake, quick):
    install_module()
    first = remote(new_exit, module="faketor", lease="de", port=9050)
    gateway.up(first, measure=False)
    prov = paths.provider_container_name("faketor", "de")
    second = first.model_copy(update={"id": "bbbbbbbb-0000-0000-0000-000000000000", "name": "two"})
    fake.ready_text = "policy=default-drop\nlistener=on\ndns=failed\n"
    with pytest.raises(gateway.GatewayError):
        gateway.up(second, measure=False)
    assert prov in fake.containers, "the provider was up before, for another exit: it stays"
    assert paths.gateway_name(second.id) not in fake.containers


def test_a_vpn_host_port_change_does_not_restart_a_tunnel_in_use(new_exit, fake, stamps, quick):
    install_vpn_module()
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    ex.expose = Expose(port=1091)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    tunnel = paths.provider_container_name("fakevpn", "x1")
    fake.containers[tunnel]["labels"][paths.EXPOSE_LABEL] = "127.0.0.1:1091"
    fake.join("kf-br-x", gw.name)
    ex.expose = Expose(port=1092)
    exits.save(ex)
    with pytest.raises(gateway.GatewayError, match="host port changed.*in use"):
        gateway.up(ex, measure=False)
    assert "kf-br-x" in fake.containers and fake.started.count(tunnel) == 1
    assert gateway.up(ex, measure=False, replace=True).notes  # asked for: it restarts


def test_the_mode_says_sealed_tunnel_or_direct(new_exit, fake):
    install_vpn_module()
    assert gateway.mode(remote(new_exit)) == "sealed"
    assert gateway.mode(new_exit(module="fakevpn", lease="x1", port=0)) == "tunnel"
    direct = remote(new_exit)
    direct.endpoint = endpoint.parse("direct")[0]
    assert gateway.mode(direct) == "direct"
    assert gateway.is_tunnel(direct), "Kiwi Custodia still leaves its tun2socks out"


def test_show_says_the_mode(new_exit, fake, capsys):
    from kiwi_proxy import cli

    ex = remote(new_exit)
    exits.save(ex)
    assert cli.main(["show", ex.name]) == 0
    assert "mode      sealed: only its upstream is reachable" in capsys.readouterr().out


# ------------------------------------------------- D2: one plan per launch
def _count(monkeypatch, target, name):
    calls = []
    real = getattr(target, name)

    def counted(*a, **k):
        calls.append(a)
        return real(*a, **k)

    monkeypatch.setattr(target, name, counted)
    return calls


def test_a_plan_handed_to_up_spares_a_second_provider_start(new_exit, fake, monkeypatch):
    install_module()
    ex = remote(new_exit, module="faketor", lease="de", port=9050)
    exits.save(ex)
    monkeypatch.setattr(
        podman, "container_id", lambda name: "c1" if name in fake.containers else None
    )
    starts = _count(monkeypatch, gateway, "_provider_up")
    pre = gateway.plan(ex)
    assert len(starts) == 1
    gateway.up(ex, measure=False, reuse=pre)
    assert len(starts) == 1, "the launch's own plan, not a second provider start"


def test_a_plain_exit_is_checked_for_reachability_once(new_exit, fake, monkeypatch):
    ex = remote(new_exit)
    exits.save(ex)
    checks = []
    monkeypatch.setattr(gateway.endpoint, "reachable", lambda ep: checks.append(ep))
    pre = gateway.plan(ex)
    gateway.up(ex, measure=False, reuse=pre)
    assert len(checks) == 1


@pytest.mark.parametrize("change", ["settings", "age", "provider"])
def test_a_plan_that_no_longer_holds_is_made_again(new_exit, fake, monkeypatch, change):
    install_module()
    ex = remote(new_exit, module="faketor", lease="de", port=9050)
    exits.save(ex)
    ident = {"v": "c1"}
    monkeypatch.setattr(podman, "container_id", lambda name: ident["v"])
    starts = _count(monkeypatch, gateway, "_provider_up")
    pre = gateway.plan(ex)
    if change == "settings":
        ex = ex.model_copy(update={"endpoint": ex.endpoint.model_copy(update={"lease": "se"})})
    elif change == "age":
        pre.made -= gateway.PLAN_REUSE_SECONDS + 1
    else:
        ident["v"] = "c2"  # the provider container was replaced since
    assert not gateway.plan_still_good(pre, ex)
    gateway.up(ex, measure=False, reuse=pre)
    assert len(starts) == 2


# ------------------------------------------- a tunnel into a used namespace
def _vpn_up(new_exit, fake):
    install_vpn_module()
    ex = new_exit(module="fakevpn", lease="x1", port=0)
    exits.save(ex)
    gw = gateway.up(ex, measure=False)
    tunnel = paths.provider_container_name("fakevpn", "x1")
    holder = paths.provider_container_name("fakevpn-ns", "x1")
    return ex, gw, tunnel, holder


def test_a_used_namespace_is_cleared_before_the_next_tunnel(new_exit, fake, stamps):
    """A killed WireGuard tunnel leaves its interface, rules and tables; the next
    one failed on "file exists" (sh3 test VM, 18 Dec 2026)."""
    ex, gw, tunnel, holder = _vpn_up(new_exit, fake)
    assert f"{holder}-clear" not in fake.started, "a new namespace has nothing to clear"
    fake.containers[tunnel]["running"] = False
    gateway.heal()
    assert fake.started[-2:] == [f"{holder}-clear", tunnel]
    assert f"{holder}-clear" not in fake.containers, "it runs once and is removed"


def test_clearing_never_touches_the_firewall():
    from kiwi_proxy.providers.base import CLEAR_NAMESPACE

    assert not any(w in CLEAR_NAMESPACE for w in ("nft", "iptables"))
    assert "lo|eth0" in CLEAR_NAMESPACE


def test_a_tunnel_that_does_not_come_back_leaves_the_holder_for_the_next_try(
    new_exit, fake, stamps, monkeypatch
):
    from kiwi_proxy.providers import base

    ex, gw, tunnel, holder = _vpn_up(new_exit, fake)
    fake.containers[tunnel]["running"] = False

    def never(self, *a, **k):
        raise base.ProviderError("no answer")

    monkeypatch.setattr(base.TunnelProvider, "_await_tunnel", never)
    assert "did not come back" in gateway.heal()[0]
    assert tunnel not in fake.containers
    assert fake.containers[holder]["running"] and fake.containers[gw.name]["running"]
