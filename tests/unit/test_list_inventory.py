"""D2: `list` asks podman once, however many exits; a podman that fails is
not shown as "nothing runs"."""

from __future__ import annotations

import json
import subprocess

import pytest

from kiwi_proxy import cli, exits, paths, podman
from kiwi_proxy.models import Endpoint


class CountingPodman:
    """podman._run that answers `ps` from a list of gateways and counts calls."""

    def __init__(self, monkeypatch, running: set[str], fail=False):
        self.calls: list[list[str]] = []
        self.running, self.fail = running, fail
        monkeypatch.setattr(podman, "available", lambda: True)
        monkeypatch.setattr(podman, "_run", self)

    def __call__(self, args, *, check=True, timeout=120):
        self.calls.append(args)
        if self.fail:
            raise podman.PodmanError("podman ps failed: cannot connect (fake)")
        if args[0] == "ps":
            rows = [
                {
                    "Names": [paths.gateway_name(i)],
                    "State": "running",
                    "Labels": {paths.ROLE_LABEL: "gateway", paths.EXIT_LABEL: i},
                }
                for i in sorted(self.running)
            ]
            # Noise that must not count: a stopped gateway, one without labels,
            # and one whose name is not the exit's gateway.
            rows += [
                {"Names": ["kf-gw-stopped"], "State": "exited",
                 "Labels": {paths.ROLE_LABEL: "gateway", paths.EXIT_LABEL: "stopped"}},
                {"Names": ["kf-other"], "State": "running", "Labels": {}},
                {"Names": ["impostor"], "State": "running",
                 "Labels": {paths.ROLE_LABEL: "gateway", paths.EXIT_LABEL: "nope"}},
            ]  # fmt: skip
            return subprocess.CompletedProcess(args, 0, json.dumps(rows), "")
        return subprocess.CompletedProcess(args, 1, "", "unexpected")


def _exits(n):
    return [exits.create(f"e{i:02}", Endpoint(host="10.64.0.1", port=1080 + i)) for i in range(n)]


@pytest.mark.parametrize("n", [7, 50])
@pytest.mark.parametrize("as_json", [False, True])
def test_list_asks_podman_once(monkeypatch, capsys, n, as_json):
    made = _exits(n)
    up = {made[1].id, made[n - 1].id}
    fake = CountingPodman(monkeypatch, up)
    assert cli.main(["list", *(["--json"] if as_json else [])]) == 0
    assert len(fake.calls) == 1 and fake.calls[0][0] == "ps"
    out = capsys.readouterr().out
    if as_json:
        rows = json.loads(out)
        assert [r["name"] for r in rows] == [e.name for e in made], "order kept"
        assert {r["id"] for r in rows if r["running"]} == up
        assert set(rows[0]) >= {"id", "name", "gateway", "running", "held"}
    else:
        lines = out.splitlines()
        assert [ln.split()[0] for ln in lines] == [e.name for e in made]
        assert [ln.split()[1] for ln in lines].count("up") == 2


def test_a_failed_query_is_not_nothing_running(monkeypatch, capsys):
    _exits(2)
    CountingPodman(monkeypatch, set(), fail=True)
    assert cli.main(["list", "--json"]) == 0
    captured = capsys.readouterr()
    assert [r["running"] for r in json.loads(captured.out)] == [None, None]
    assert "could not ask podman" in captured.err
    cli.main(["list"])
    assert all(ln.split()[1] == "?" for ln in capsys.readouterr().out.splitlines())


def test_without_podman_nothing_is_up(monkeypatch, capsys):
    _exits(2)
    monkeypatch.setattr(podman, "available", lambda: False)
    assert cli.main(["list", "--json"]) == 0
    assert [r["running"] for r in json.loads(capsys.readouterr().out)] == [False, False]


def test_running_names_is_one_query_and_strict(monkeypatch):
    calls = []

    def run(args, *, check=True, timeout=120):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "kf-br-aaa\nkf-br-bbb\nkf-gw-x\n", "")

    monkeypatch.setattr(podman, "available", lambda: True)
    monkeypatch.setattr(podman, "_run", run)
    assert podman.running_names("kf-br-") == {"kf-br-aaa", "kf-br-bbb"}
    assert len(calls) == 1 and "name=^kf-br-" in calls[0]
