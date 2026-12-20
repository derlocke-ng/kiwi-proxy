"""Exits and module settings in snapshots, and the `snapshot` commands."""

from __future__ import annotations

import io
import json
import shutil
from pathlib import Path

import pytest
from test_snapshots import PASS, _fast_gpg, _gpg_home, device  # noqa: F401 - autouse fixtures

from kiwi_proxy import cli, exits, gateway, paths, podman, secrets, snapshots
from kiwi_proxy.models import Endpoint, Expose
from kiwi_proxy.snapshots import crypt, items

pytestmark = pytest.mark.skipif(
    bool(crypt.missing_tools()), reason="snapshots need gpg and zstd on the test machine"
)


@pytest.fixture(autouse=True)
def _down(monkeypatch):
    monkeypatch.setattr(gateway, "is_up", lambda exit_id: False)


def two_devices(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS, device_name="lime")
    return shared


# ------------------------------------------------------------------ exits
def test_an_exit_travels_with_its_passwords(tmp_path, monkeypatch):
    shared = two_devices(tmp_path, monkeypatch)
    ex = exits.create(
        "mullvad",
        Endpoint(host="10.64.0.1", port=1080, username="me"),
        password="upstream-secret",
        expose=Expose(port=1081, username="host"),
        expose_password="host-secret",
    )
    assert items.auto_exit(ex) is None

    device(tmp_path, monkeypatch, "titan")
    snapshots.setup(shared, PASS, device_name="titan")
    assert exits.list_exits() == []
    kind, item, name = items.find_in_folder("mullvad")
    assert (kind, item, name) == ("exit", ex.id, "mullvad")
    head = snapshots.relation(kind, item, here=False).head
    restored = items.restore_exit(item, head.id)
    assert restored.name == "mullvad" and restored.endpoint.username == "me"
    assert secrets.lookup(ex.id) == "upstream-secret"
    assert secrets.lookup(ex.id, kind="expose") == "host-secret"
    assert snapshots.relation("exit", ex.id, here=True).state == "same"


def test_an_exit_is_not_restored_under_a_running_gateway_or_over_another(tmp_path, monkeypatch):
    shared = two_devices(tmp_path, monkeypatch)
    ex = exits.create("work", Endpoint(host="10.64.0.1", port=1080))
    meta = items.take_exit(ex)
    monkeypatch.setattr(gateway, "is_up", lambda exit_id: exit_id == ex.id)
    with pytest.raises(snapshots.SnapshotError, match="take it down first"):
        items.restore_exit(ex.id, meta.id)

    monkeypatch.setattr(gateway, "is_up", lambda exit_id: False)
    device(tmp_path, monkeypatch, "titan")
    snapshots.setup(shared, PASS, device_name="titan")
    exits.create("work", Endpoint(host="192.0.2.9", port=1080))  # another exit, same name
    with pytest.raises(snapshots.SnapshotError, match="already exists here"):
        items.restore_exit(ex.id, meta.id)
    assert exits.find_by_name("work").endpoint.host == "192.0.2.9"  # untouched


def test_restoring_over_a_changed_exit_keeps_it_aside(tmp_path, monkeypatch):
    two_devices(tmp_path, monkeypatch)
    ex = exits.create("work", Endpoint(host="10.64.0.1", port=1080))
    first = items.take_exit(ex)
    ex.notes = "changed here"
    exits.save(ex)
    snapshots.mark_changed("exit", ex.id)
    items.restore_exit(ex.id, first.id)
    assert exits.load(ex.id).notes == ""
    history = snapshots.history("exit", ex.id)
    aside = [m for m in history if m.aside]
    assert len(aside) == 1  # the changed copy, restorable
    items.restore_exit(ex.id, aside[0].id)
    assert exits.load(ex.id).notes == "changed here"


# ---------------------------------------------------------------- modules
class FakeSecrets:
    def __init__(self, monkeypatch):
        self.store: dict[str, str] = {}
        monkeypatch.setattr(podman, "available", lambda: True)
        monkeypatch.setattr(podman, "ps", lambda all_=True, labels=None: [])
        monkeypatch.setattr(
            podman,
            "secret_names",
            lambda prefix="": sorted(n for n in self.store if n.startswith(prefix)),
        )
        monkeypatch.setattr(podman, "secret_value", lambda n: self.store[n])
        monkeypatch.setattr(podman, "secret_set", lambda n, v: self.store.__setitem__(n, v))


def test_module_settings_travel_with_their_secret(tmp_path, monkeypatch):
    shared = two_devices(tmp_path, monkeypatch)
    fake = FakeSecrets(monkeypatch)
    state = paths.module_state_dir("mysterium")
    (state / "myst" / "keystore").mkdir(parents=True)
    (state / "myst" / "keystore" / "UTC--key").write_text('{"address": "88994e"}')
    (state / "myst" / "kf-consumer-id").write_text("0x88994e\n")
    fake.store["kf-mod-mysterium-passphrase"] = "wallet pass\n"
    assert items.auto_module("mysterium") is None

    device(tmp_path, monkeypatch, "titan")
    fake.store.clear()
    snapshots.setup(shared, PASS, device_name="titan")
    assert not items.module_has_state("mysterium")
    head = snapshots.relation("module", "mysterium", here=False).head
    items.restore_module("mysterium", head.id)
    state = paths.module_state_dir("mysterium")
    assert (state / "myst" / "kf-consumer-id").read_text() == "0x88994e\n"
    assert (state / "myst" / "keystore" / "UTC--key").is_file()
    assert fake.store == {"kf-mod-mysterium-passphrase": "wallet pass\n"}


def test_a_module_may_leave_out_what_it_rebuilds():
    patterns = ("myst/mainnet", "*.cache")
    assert items._excluded("myst/mainnet", patterns)
    assert items._excluded("myst/mainnet/db/myst.db", patterns)
    assert items._excluded("exit-countries.cache", patterns)
    assert not items._excluded("myst/keystore/UTC--x", patterns)


# -------------------------------------------------------------------- CLI
def run(monkeypatch, capsys, *argv, stdin: str | None = None):
    if stdin is not None:
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out + out.err


def test_the_cli_round_trip(tmp_path, monkeypatch, capsys, empty_podman):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    code, _ = run(monkeypatch, capsys, "add", "mullvad", "socks5://u:pw@10.64.0.1:1080")
    assert code == 0
    code, out = run(
        monkeypatch, capsys, "snapshot", "setup", str(shared), "--device", "lime",
        "--passphrase-stdin", stdin=PASS + "\n",
    )  # fmt: skip
    assert code == 0 and "made" in out
    code, out = run(monkeypatch, capsys, "snapshot", "now")
    assert code == 0 and "exit mullvad: snapshot taken" in out
    code, out = run(monkeypatch, capsys, "set", "mullvad", "--notes", "on lime")
    assert code == 0 and "no snapshot taken" not in out  # automatic, quietly

    device(tmp_path, monkeypatch, "titan")
    code, out = run(
        monkeypatch, capsys, "snapshot", "setup", str(shared), "--passphrase-stdin",
        stdin=PASS + "\n",
    )  # fmt: skip
    assert code == 0 and "joined" in out
    code, out = run(monkeypatch, capsys, "snapshot", "list")
    assert "mullvad" in out and "not on this device" in out
    code, out = run(monkeypatch, capsys, "snapshot", "restore", "mullvad")
    assert code == 0 and "restored exit mullvad" in out
    assert exits.find_by_name("mullvad").notes == "on lime"
    code, out = run(monkeypatch, capsys, "snapshot", "history", "mullvad")
    assert code == 0 and out.count("lime") == 2

    code, out = run(monkeypatch, capsys, "snapshot", "forget", "mullvad")
    assert code == 1 and "--yes" in out
    code, out = run(monkeypatch, capsys, "snapshot", "lock")
    code, out = run(monkeypatch, capsys, "snapshot", "list")
    assert code == 1 and "locked" in out


def test_status_before_setup(tmp_path, monkeypatch, capsys):
    device(tmp_path, monkeypatch, "lime")
    code, out = run(monkeypatch, capsys, "snapshot", "status")
    assert code == 0 and "not set up" in out


def test_settings_file_is_shared_and_strict(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    raw = json.loads(snapshots.settings_path().read_text())
    assert set(raw) == {"folder", "device_name", "device_id", "keep", "automatic", "ask_older"}
    assert Path(raw["folder"]).is_absolute()
    assert PASS not in snapshots.settings_path().read_text()


def test_a_module_with_only_a_cache_has_nothing_to_snapshot(tmp_path, monkeypatch):
    two_devices(tmp_path, monkeypatch)
    fake = FakeSecrets(monkeypatch)
    monkeypatch.setattr(items, "_module_excludes", lambda name: ("exit-countries.json",))
    state = paths.module_state_dir("tor")
    state.mkdir(parents=True)
    (state / "exit-countries.json").write_text("{}")
    assert not items.module_has_state("tor")
    fake.store["kf-mod-tor-token"] = "t"
    assert items.module_has_state("tor")


def test_a_kept_passphrase_is_looked_up_once(tmp_path, monkeypatch):
    two_devices(tmp_path, monkeypatch)
    snapshots._session.clear()
    calls = []
    real = snapshots.keyring.lookup
    monkeypatch.setattr(snapshots.keyring, "lookup", lambda fid: calls.append(fid) or real(fid))
    for _ in range(3):
        snapshots.folder()
    assert len(calls) == 1


# ------------------------------------------------- S1: restores all or nothing
def test_a_restore_whose_keyring_fails_leaves_the_exit_as_it_was(tmp_path, monkeypatch):
    two_devices(tmp_path, monkeypatch)
    ex = exits.create("work", Endpoint(host="10.64.0.1", port=1080, username="u"), password="old")
    first = items.take_exit(ex)
    secrets.store(ex.id, "newer")
    ex.notes = "changed here"
    exits.save(ex)
    snapshots.mark_changed("exit", ex.id)
    before = (paths.exit_dir(ex.id) / "exit.json").read_text()
    real = secrets.store

    def broken(exit_id, value, **k):
        if value == "old":
            raise OSError("the keyring is locked (fake)")
        return real(exit_id, value, **k)

    monkeypatch.setattr(secrets, "store", broken)
    with pytest.raises(OSError):
        items.restore_exit(ex.id, first.id)
    assert (paths.exit_dir(ex.id) / "exit.json").read_text() == before
    assert secrets.lookup(ex.id) == "newer"
    assert snapshots.relation("exit", ex.id, here=True).state != "same"


def test_a_module_restore_whose_secret_fails_keeps_the_old_settings(tmp_path, monkeypatch):
    two_devices(tmp_path, monkeypatch)
    fake = FakeSecrets(monkeypatch)
    monkeypatch.setattr(podman, "secret_rm", lambda n: fake.store.pop(n, None))
    state = paths.module_state_dir("mysterium")
    (state / "myst").mkdir(parents=True)
    (state / "myst" / "kf-consumer-id").write_text("0xold\n")
    fake.store["kf-mod-mysterium-passphrase"] = "old pass"
    first = items.take_module("mysterium")
    (state / "myst" / "kf-consumer-id").write_text("0xnew\n")
    fake.store["kf-mod-mysterium-passphrase"] = "new pass"

    def broken(n, v):
        raise OSError("podman secret create failed (fake)")

    monkeypatch.setattr(podman, "secret_set", broken)
    with pytest.raises(OSError):
        items.restore_module("mysterium", first.id)
    assert (state / "myst" / "kf-consumer-id").read_text() == "0xnew\n"
    assert fake.store == {"kf-mod-mysterium-passphrase": "new pass"}
    assert not [p for p in state.parent.iterdir() if p.name.startswith(".mysterium.old")]


def test_an_open_host_port_waits_for_a_yes_on_another_device(tmp_path, monkeypatch, capsys):
    shared = two_devices(tmp_path, monkeypatch)
    ex = exits.create(
        "lan", Endpoint(host="10.64.0.1", port=1080), expose=Expose(bind="0.0.0.0", port=1081)
    )
    meta = items.take_exit(ex)
    # Restoring on the device it came from keeps it as it was.
    items.restore_exit(ex.id, meta.id)
    assert exits.load(ex.id).expose is not None

    device(tmp_path, monkeypatch, "titan")
    snapshots.setup(shared, PASS, device_name="titan")
    restored = items.restore_exit(ex.id, meta.id)
    assert restored.expose is None, "not open to titan's network without a yes"
    held, source = exits.pending_expose(ex.id)
    assert held.address == "0.0.0.0:1081" and source == "lime"
    monkeypatch.setattr(gateway, "mode", lambda e: "sealed", raising=False)
    cli.main(["set", "lan", "--expose", "0.0.0.0:1081", "--expose-open"])
    assert exits.load(ex.id).expose.address == "0.0.0.0:1081"
    assert exits.pending_expose(ex.id) is None


def test_a_snapshot_taken_before_s1_still_restores(tmp_path, monkeypatch):
    """Snapshots carry exit.json and secrets.json as before: nothing in their
    format changed, so one from an older version restores."""
    two_devices(tmp_path, monkeypatch)
    ex = exits.create("old", Endpoint(host="10.64.0.1", port=1080, username="u"), password="p")
    meta = items.take_exit(ex)
    exits.delete(ex.id)
    secrets.clear(ex.id)
    assert items.restore_exit(ex.id, meta.id).name == "old"
    assert secrets.lookup(ex.id) == "p"


# ---------------------------------------------- what no snapshot holds is kept
PURSE_SRC = """
from kiwi_proxy.models import ContainerSpec, ProviderManifest
from kiwi_proxy.providers.base import Account, ContainerProvider, Setting

MANIFEST = ProviderManifest(name="purse", title="Purse", image="example.com/w:latest",
                            socks_port=1080, needs_account=True)


class Purse(ContainerProvider):
    manifest = MANIFEST
    account_noun = "wallet"

    def container_spec(self, ctx, *, lease=None, country=None):
        return ContainerSpec(name=ctx.container_name(lease), image=ctx.image, network=ctx.network)

    def _keys(self, ctx):
        return sorted((ctx.state_dir / "keystore").glob("*"))

    def accounts(self, ctx, *, refresh=False, only=None):
        return [Account(id=p.name, name=p.name) for p in self._keys(ctx)]

    def account_new_settings(self, ctx):
        return [Setting("name", "Name")]

    def account_new(self, ctx, values):
        (ctx.state_dir / "keystore").mkdir(parents=True, exist_ok=True)
        (ctx.state_dir / "keystore" / values["name"]).write_bytes(b"key of " + values["name"].encode())
        return ["made"]

    def account_of(self, ctx, options):
        return None

    def account_rename(self, ctx, account, name):
        (ctx.state_dir / "keystore" / account).rename(ctx.state_dir / "keystore" / name)

    def account_remove(self, ctx, account):
        (ctx.state_dir / "keystore" / account).rename(ctx.state_dir / account)
        return ["removed"]


PROVIDER = Purse()
"""


@pytest.fixture
def purse(tmp_path, monkeypatch):
    two_devices(tmp_path, monkeypatch)
    FakeSecrets(monkeypatch)
    mdir = paths.module_dir("purse")
    mdir.mkdir(parents=True)
    (mdir / "provider.py").write_text(PURSE_SRC)
    return paths.module_state_dir("purse") / "keystore"


def automatic(on: bool) -> None:
    s = snapshots.load_settings()
    s.automatic = on
    snapshots.save_settings(s)


@pytest.mark.parametrize("auto", [True, False])
def test_a_wallet_made_after_the_snapshot_survives_restoring_it(purse, monkeypatch, capsys, auto):
    automatic(auto)
    assert run(monkeypatch, capsys, "module", "account", "purse", "new", "name=first")[0] == 0
    first = items.take_module("purse")
    assert run(monkeypatch, capsys, "module", "account", "purse", "new", "name=second")[0] == 0
    code, out = run(
        monkeypatch, capsys, "snapshot", "restore", "module:purse", "--id", first.id, "--yes"
    )
    assert code == 0 and "kept as a snapshot" in out
    assert [p.name for p in purse.iterdir()] == ["first"]
    held = [m for m in snapshots.history("module", "purse") if m.id != first.id]
    assert held, "the second wallet's key is in no snapshot: it is gone"
    items.restore_module("purse", held[0].id)
    assert (purse / "second").read_bytes() == b"key of second"


def test_an_account_change_takes_the_automatic_snapshot(purse, monkeypatch, capsys):
    automatic(True)
    run(monkeypatch, capsys, "module", "account", "purse", "new", "name=first")
    assert len(snapshots.history("module", "purse")) == 1
    run(monkeypatch, capsys, "module", "account", "purse", "rename", "first", "main")
    run(monkeypatch, capsys, "module", "account", "purse", "rm", "main")
    assert len(snapshots.history("module", "purse")) == 3


def test_an_exit_changed_with_automatic_snapshots_off_is_kept_too(tmp_path, monkeypatch, capsys):
    two_devices(tmp_path, monkeypatch)
    automatic(False)
    ex = exits.create("work", Endpoint(host="10.64.0.1", port=1080))
    first = items.take_exit(ex)
    assert run(monkeypatch, capsys, "set", "work", "--notes", "only here")[0] == 0
    items.restore_exit(ex.id, first.id)
    aside = [m for m in snapshots.history("exit", ex.id) if m.aside]
    assert len(aside) == 1
    items.restore_exit(ex.id, aside[0].id)
    assert exits.load(ex.id).notes == "only here"


def test_podman_failing_midway_leaves_the_wallets_where_they_were(purse, monkeypatch, capsys):
    run(monkeypatch, capsys, "module", "account", "purse", "new", "name=first")
    first = items.take_module("purse")
    run(monkeypatch, capsys, "module", "account", "purse", "new", "name=second")
    real, calls = podman.secret_names, []

    def names(prefix=""):
        calls.append(prefix)
        if failing and len(calls) >= failing:
            raise podman.PodmanError("podman timed out (injected)")
        return real(prefix)

    monkeypatch.setattr(podman, "secret_names", names)
    failing = 0
    items.restore_module("purse", first.id)
    total = len(calls)
    undo = next(m for m in snapshots.history("module", "purse") if m.aside)
    items.restore_module("purse", undo.id)
    for failing in range(1, total + 1):
        calls.clear()
        with pytest.raises(podman.PodmanError, match="injected"):
            items.restore_module("purse", first.id)
        assert (purse / "second").read_bytes() == b"key of second", f"lost at call {failing}"


@pytest.mark.parametrize("had_settings", [False, True])
def test_a_module_restore_that_fails_leaves_nothing_of_itself(purse, monkeypatch, had_settings):
    state = paths.module_state_dir("purse")
    (state / "keystore").mkdir(parents=True)
    (state / "keystore" / "new").write_text("from the snapshot")
    podman.secret_set("kf-mod-purse-pass", "x")
    meta = items.take_module("purse")
    shutil.rmtree(state)
    if had_settings:
        (state / "keystore").mkdir(parents=True)
        (state / "keystore" / "old").write_text("what was here")

    def full(name, value):
        raise podman.PodmanError("no space left on device (injected)")

    monkeypatch.setattr(podman, "secret_set", full)
    with pytest.raises(podman.PodmanError, match="injected"):
        items.restore_module("purse", meta.id)
    if had_settings:
        assert [p.name for p in (state / "keystore").iterdir()] == ["old"]
    else:
        assert not state.exists()


def test_the_list_shows_several_items_of_a_kind_by_name(
    tmp_path, monkeypatch, capsys, empty_podman
):
    """It compared snapshots with each other, or with none, and failed."""
    two_devices(tmp_path, monkeypatch)
    for name in ("zeta", "Alpha", "mid"):
        ex = exits.create(name, Endpoint(host="10.64.0.1", port=1080))
        if name != "mid":  # one that was never snapshotted
            items.take_exit(ex)
    code, out = run(monkeypatch, capsys, "snapshot", "list")
    assert code == 0
    assert [line.split()[1] for line in out.splitlines()] == ["Alpha", "mid", "zeta"]
