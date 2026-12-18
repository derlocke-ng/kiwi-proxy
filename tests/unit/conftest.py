import datetime as dt

import pytest

from kiwi_proxy import endpoint
from kiwi_proxy.models import Endpoint, Exit

# The reachability check would really connect to the made-up addresses the
# tests use; test_endpoint tests the real one through this name.
REAL_REACHABLE = endpoint.reachable


@pytest.fixture(autouse=True)
def _hermetic(tmp_path, monkeypatch):
    """No test reads or writes the real exit store, keyring or runtime dir, and
    none connects to a proxy."""
    for var in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"):
        monkeypatch.setenv(var, str(tmp_path / var.lower()))
    monkeypatch.setenv("KIWI_PROXY_SECRETS", "file")
    monkeypatch.setattr(endpoint, "reachable", lambda ep, timeout=None: None)
    # nor removes this machine's containers (the window does at start)
    from kiwi_proxy import storage

    monkeypatch.setattr(storage, "remove_leftovers", lambda app: [])
    # nor builds this machine's gateway image
    from kiwi_proxy import gateway

    monkeypatch.setattr(gateway, "_ensure_current_gateway_image", lambda: None)
    # nor runs podman at all: a unit test that reaches the real command fails
    # here, on every machine, instead of passing where podman works and failing
    # (or building images) elsewhere. Stub the podman function it needs.
    from kiwi_proxy import podman

    monkeypatch.setattr(podman, "subprocess", NoPodman())


class UnexpectedPodman(AssertionError):
    pass


@pytest.fixture
def empty_podman(monkeypatch):
    """Podman's read-only questions answered as on a machine with no kiwi
    containers, images or secrets, for tests that pass through them (a list,
    a status, the window's checks). Anything that would change the machine
    still fails through NoPodman."""
    from kiwi_proxy import podman

    monkeypatch.setattr(podman, "available", lambda: True)
    monkeypatch.setattr(podman, "version", lambda: "podman version 5 (empty_podman)")
    monkeypatch.setattr(podman, "ps", lambda all_=True, labels=None: [])
    monkeypatch.setattr(podman, "exists", lambda name: False)
    monkeypatch.setattr(podman, "is_running", lambda name: False)
    monkeypatch.setattr(podman, "image_exists", lambda image: False)
    monkeypatch.setattr(podman, "secret_names", lambda prefix="": [])
    monkeypatch.setattr(podman, "secret_exists", lambda name: False)
    monkeypatch.setattr(podman, "labels", lambda name: {})
    monkeypatch.setattr(podman, "container_ip", lambda name, network: None)
    monkeypatch.setattr(podman, "container_env", lambda name, key: None)
    monkeypatch.setattr(podman, "container_image_id", lambda name: None)
    monkeypatch.setattr(podman, "state", lambda name: "absent")
    monkeypatch.setattr(podman, "image_id", lambda image: None)
    return podman


class NoPodman:
    """Stands in for the subprocess module inside kiwi_proxy.podman: everything
    passes through except running podman itself."""

    def __getattr__(self, name):
        import subprocess

        return getattr(subprocess, name)

    @staticmethod
    def run(args, *a, **kw):
        import subprocess

        # A test that fakes subprocess.run itself (test_podman) gets its fake.
        if subprocess.run is _REAL_RUN and args and str(args[0]).rsplit("/", 1)[-1] == "podman":
            raise UnexpectedPodman(f"a unit test ran podman: {' '.join(map(str, args))}")
        return subprocess.run(args, *a, **kw)


import subprocess as _subprocess  # noqa: E402

_REAL_RUN = _subprocess.run


def make_exit(module=None, lease=None, port=1080, **kw) -> Exit:
    return Exit(
        id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        name="work",
        created=dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
        endpoint=Endpoint(host="10.64.0.1", port=port, module=module, lease=lease),
        **kw,
    )


@pytest.fixture
def new_exit():
    """make_exit, for tests: new_exit(module="tor", lease="de", port=9050)."""
    return make_exit
