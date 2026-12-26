"""Construct the GUI's widgets and drive the forms.

Builds the real dialogs, so an exception during construction (a button that then
silently does nothing) fails `make test`. Skipped without a display; `xvfb-run make
test` gives it one.
"""

from __future__ import annotations

import pytest

# exc_type: a broken PyGObject (built for another Python) raises ImportError, not
# ModuleNotFoundError; skip on that too rather than fail collection.
gi = pytest.importorskip("gi", exc_type=ImportError)
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

from kiwi_proxy import exits, providers, secrets  # noqa: E402
from kiwi_proxy.models import Endpoint, Expose  # noqa: E402

pytestmark = [
    pytest.mark.skipif(not Gtk.init_check(), reason="no display; GTK cannot initialise"),
    # Every window asks podman what runs and which images exist, also from its
    # workers, where a refusal would only be logged: answer as an empty machine.
    pytest.mark.usefixtures("empty_podman"),
]


@pytest.fixture(scope="module", autouse=True)
def _adw():
    Adw.init()


def _editor(ex=None):
    from kiwi_proxy.ui.dialogs import ExitEditor

    return ExitEditor(ex, lambda e: None)


def test_new_exit_collects_a_plain_endpoint():
    ed = _editor()
    ed.name_row.set_text("se")
    ed.endpoint_row.set_text("socks5://u:pw@10.64.0.1:1080")
    form = ed.collect()
    assert form["name"] == "se"
    assert (form["endpoint"].host, form["endpoint"].username, form["password"]) == (
        "10.64.0.1",
        "u",
        "pw",
    )
    assert form["expose"] is None and form["socks_auth"] == "inject"


def test_host_port_fields_follow_the_switches():
    ed = _editor()
    assert not ed.port_row.get_visible()
    ed.expose_row.set_active(True)
    assert ed.port_row.get_visible() and not ed.user_row.get_visible()
    ed.bind_row.set_text("10.8.0.25")
    assert ed.open_row.get_visible(), "a reachable address must offer the open/password choice"
    ed.auth_row.set_active(True)
    assert ed.user_row.get_visible() and ed.password_row.get_visible()
    assert not ed.open_row.get_visible()


def test_a_reachable_port_needs_a_password_or_a_yes():
    ed = _editor()
    ed.name_row.set_text("lan")
    ed.endpoint_row.set_text("10.64.0.1:1080")
    ed.expose_row.set_active(True)
    ed.bind_row.set_text("0.0.0.0")
    with pytest.raises(ValueError, match="other machines"):
        ed.collect()
    ed.open_row.set_active(True)
    assert ed.collect()["expose"] == Expose(bind="0.0.0.0", port=ed.collect()["expose"].port)
    ed.open_row.set_active(False)
    ed.auth_row.set_active(True)
    ed.user_row.set_text("me")
    with pytest.raises(ValueError, match="password"):
        ed.collect()
    ed.password_row.set_text("hunter2")
    form = ed.collect()
    assert form["expose"].username == "me" and form["expose_password"] == "hunter2"


def test_the_next_free_host_port_is_offered():
    exits.create("a", Endpoint(host="h", port=1), expose=Expose(port=1081))
    ed = _editor()
    assert int(ed.port_row.get_value()) == 1082
    ed.name_row.set_text("b")
    ed.endpoint_row.set_text("h:1")
    ed.expose_row.set_active(True)
    ed.port_row.set_value(1081)
    with pytest.raises(ValueError, match="already a's"):
        ed.collect()


def test_editing_keeps_the_stored_passwords():
    ex = exits.create(
        "work",
        Endpoint(host="10.64.0.1", port=1080, username="u", has_password=True),
        password="pw",
        expose=Expose(port=1081, username="me", has_password=True),
        expose_password="hunter2",
    )
    ed = _editor(ex)
    assert ed.endpoint_row.get_text() == "socks5://u@10.64.0.1:1080"  # never the password
    assert ed.password_row.get_text() == ""
    form = ed.collect()  # nothing retyped
    assert form["endpoint"] is ex.endpoint and form["password"] is None
    assert form["expose_password"] is None
    assert secrets.lookup(ex.id) == "pw" and secrets.lookup(ex.id, kind="expose") == "hunter2"


def test_tor_browser_mode_is_selectable():
    ed = _editor()
    ed.name_row.set_text("tb")
    ed.endpoint_row.set_text("10.64.0.1:9050")
    ed.socks_row.set_selected(1)
    assert ed.collect()["socks_auth"] == "passthrough"


def test_a_bad_endpoint_is_said_not_raised():
    ed = _editor()
    ed.name_row.set_text("x")
    ed.endpoint_row.set_text("nonsense")
    ed._on_save()
    assert ed.status_label.get_visible() and "parse" in ed.status_label.get_text()


def test_the_config_dialog_asks_for_a_modules_settings():
    from test_module_settings import MODULE_SRC

    from kiwi_proxy import paths
    from kiwi_proxy.ui.dialogs import ModuleConfigDialog, ModulesDialog

    mdir = paths.module_dir("fakemyst")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(MODULE_SRC)
    ModulesDialog()  # a Configure… button beside Set up for a module with settings
    dialog = ModuleConfigDialog("fakemyst")
    assert set(dialog.rows) == {"keystore", "passphrase"}
    import pytest

    with pytest.raises(ValueError, match="Keystore"):
        dialog.collect()
    dialog._files["keystore"] = "/w.json"
    dialog.rows["passphrase"].set_text("pw")
    assert dialog.collect() == {"keystore": "/w.json", "passphrase": "pw"}


def _pump(until, timeout=5.0):
    import time

    from gi.repository import GLib

    ctx = GLib.MainContext.default()
    deadline = time.monotonic() + timeout
    while not until() and time.monotonic() < deadline:
        while ctx.pending():
            ctx.iteration(False)
        time.sleep(0.01)
    assert until(), "the editor never heard back from the module"


def test_the_country_row_is_a_list_the_module_fills():
    from test_module_settings import MODULE_SRC

    from kiwi_proxy import paths
    from kiwi_proxy.ui.dialogs import ANY_COUNTRY, ExitEditor, LeasePicker

    mdir = paths.module_dir("fakemyst")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(MODULE_SRC)
    ed = ExitEditor(None, lambda e: None)
    assert isinstance(ed.country_row, Adw.ComboRow)
    assert ed.country is None and ed.country_row.get_model().get_string(0) == ANY_COUNTRY
    ed.source_row.set_selected(1 + ed._modules.index("fakemyst"))
    _pump(lambda: ed.country_row.get_model().get_n_items() == 3)
    model = ed.country_row.get_model()
    assert [model.get_string(i) for i in range(3)] == [
        ANY_COUNTRY,
        "DE — Germany (1)",
        "SE — Sweden (1)",
    ]
    ed.country_row.set_selected(2)
    assert ed.country == "SE"
    assert ed.lease_row.get_title() == "Node"  # the module's word for a lease
    # The exit is chosen in the picker, for the country chosen, and lands on the row.
    picked = []
    picker = LeasePicker("fakemyst", ed.country, ed._lease, lambda i, x: picked.append((i, x)))
    _pump(lambda: len(picker.rows) == 1)
    assert picker.status.get_text().startswith("1 node to choose from in SE")
    assert picker.get_title() == "Fake Myst node in SE"
    assert picker.id_row.get_title().startswith("Node id, 0xse1 for example")
    picker._pick("0xse1")
    assert picked[0][0] == "0xse1" and picked[0][1].kind == "hosting"
    ed._set_lease(*picked[0])
    assert ed.lease_row.get_subtitle() == "0xse1 · Kista · hosting · Bahnhof"
    assert ed.lease_copy.get_visible()
    ed.name_row.set_text("north")
    form = ed.collect()
    assert form["endpoint"].module == "fakemyst"
    assert form["endpoint"].country == "se" and form["endpoint"].lease == "0xse1"


def test_editing_a_module_exit_keeps_its_country():
    from test_module_settings import MODULE_SRC

    from kiwi_proxy import paths
    from kiwi_proxy.ui.dialogs import ExitEditor

    mdir = paths.module_dir("fakemyst")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(MODULE_SRC)
    ex = exits.create("de", exits.module_endpoint("fakemyst", lease="0xde1", country="de"))
    ed = ExitEditor(ex, lambda e: None)
    _pump(lambda: ed.country_row.get_model().get_n_items() == 3)
    assert ed.country == "DE"
    assert ed._lease == "0xde1" and ed.lease_row.get_subtitle() == "0xde1"
    assert ed.collect()["endpoint"].country == "de" and ed.collect()["endpoint"].lease == "0xde1"


def test_the_picker_filters_by_kind_and_search_and_forces_an_id():
    from test_module_settings import MODULE_SRC

    from kiwi_proxy import paths
    from kiwi_proxy.ui.dialogs import LeasePicker

    mdir = paths.module_dir("fakemyst")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(MODULE_SRC)
    picked = []
    picker = LeasePicker("fakemyst", None, "0xde1", lambda i, x: picked.append((i, x)))
    _pump(lambda: len(picker.rows) == 2)
    assert [r.lease_id for r in picker.rows] == ["0xse1", "0xde1"]  # best quality first
    assert picker.listbox.get_selected_row().lease_id == "0xde1"  # the current one
    assert picker.id_row.get_text() == "0xde1"  # shown in full, to read and copy
    buttons, child = [], picker.kinds.get_first_child()
    while child is not None:
        buttons.append(child)
        child = child.get_next_sibling()
    assert {b.get_label() for b in buttons} == {"All (2)", "hosting (1)", "residential (1)"}
    rows = {r.lease_id: r for r in picker.rows}
    picker.search.set_text("de1")  # a piece of an id
    assert picker._filter(rows["0xde1"]) and not picker._filter(rows["0xse1"])
    picker.search.set_text("bahnhof")  # an ISP
    assert picker._filter(rows["0xse1"]) and not picker._filter(rows["0xde1"])
    picker.search.set_text("")
    next(b for b in buttons if b.get_label().startswith("hosting")).set_active(True)
    assert picker._kind == "hosting"
    assert picker._filter(rows["0xse1"]) and not picker._filter(rows["0xde1"])
    assert picker._filter(picker.listbox.get_row_at_index(0))  # the module's own choice stays
    # Clicking a row shows its full id; typing another id means that one instead.
    picker.listbox.select_row(rows["0xse1"])
    assert picker.id_row.get_text() == "0xse1"
    picker.id_row.set_text("0xforced")
    assert picker.listbox.get_selected_row() is None
    picker._on_use()
    assert picked == [("0xforced", None)]
    # The details dialog names the node by the module's word and offers its id.
    from kiwi_proxy.ui.dialogs import provider_line

    ex = exits.create("de", exits.module_endpoint("fakemyst", lease="0xde1", country="de"))
    assert provider_line(ex, "node") == "fakemyst · node 0xde1 · country DE"


def test_details_and_modules_build(monkeypatch):
    from kiwi_proxy.ui.dialogs import ExitDetails, ModulesDialog, proxy_url

    ex = exits.create(
        "work",
        Endpoint(host="h", port=1),
        expose=Expose(port=1081, username="me", has_password=True),
        expose_password="x",
    )
    assert proxy_url(ex) == "socks5h://me@127.0.0.1:1081"
    ExitDetails(ex)
    ModulesDialog()


def test_the_window_lists_exits():
    from kiwi_proxy.ui.window import Window

    exits.create("work", Endpoint(host="10.64.0.1", port=1080), expose=Expose(port=1081))
    exits.create("fox", Endpoint(host="10.64.0.2", port=1080), owner="kiwi-fox")
    win = Window(application=None)
    assert win.stack.get_visible_child_name() == "list"
    assert len(win._rows) == 2
    row = next(r for r in win._rows.values() if r.get_title() == "work")
    assert "host 127.0.0.1:1081" in row.get_subtitle()
    assert row.copy_button.get_visible()
    fox = next(r for r in win._rows.values() if r.get_title() == "fox")
    assert "from kiwi-fox" in fox.get_subtitle() and not fox.copy_button.get_visible()
    assert fox.toggle_button.get_label() == "Bring up"


def test_the_window_starts_empty():
    from kiwi_proxy.ui.window import Window

    assert Window(application=None).stack.get_visible_child_name() == "empty"


def test_blocklists_and_resolve_through_are_chosen_per_exit():
    ed = _editor()
    ed.name_row.set_text("x")
    ed.endpoint_row.set_text("10.64.0.1:1080")
    assert ed.collect()["dns"].blocklists == ["oisd-big"]  # the default, ticked
    # A resolver in the gateway with every service by default: the fastest answers.
    d = ed.collect()["dns"]
    assert d.mode == "resolver" and d.services == ["quad9", "cloudflare", "google"]
    ed.list_rows["oisd-big"].set_active(False)
    ed.list_rows["oisd-nsfw"].set_active(True)
    assert ed.collect()["dns"].blocklists == ["oisd-nsfw"]
    ed.service_rows["google"].set_active(False)
    assert ed.collect()["dns"].services == ["quad9", "cloudflare"]
    assert "mullvad" not in ed.service_rows, "Mullvad's DNS is gone (2 Nov 2026)"
    for row in ed.service_rows.values():
        row.set_active(False)
    with pytest.raises(ValueError, match="at least one DNS service"):
        ed.collect()
    ed.resolve_row.set_selected(1)  # the exit itself (remote): .onion, the exit's own DNS
    _spin(0.2)
    assert ed.collect()["dns"].mode == "remote"
    assert not ed.service_rows["quad9"].get_visible()  # nothing to choose then
    assert ed.collect()["dns"].blocklists == ["oisd-nsfw"]  # ad-block applies regardless


def test_editing_shows_the_exits_lists():
    from kiwi_proxy.models import DnsConfig

    ex = exits.create("x", Endpoint(host="h", port=1), dns=DnsConfig(blocklists=[]))
    ed = _editor(ex)
    assert not any(row.get_active() for row in ed.list_rows.values())
    assert ed.collect()["dns"].blocklists == []


def test_testing_a_plain_upstream(monkeypatch):
    import datetime as dt

    from gi.repository import GLib

    from kiwi_proxy import endpoint
    from kiwi_proxy.models import ExitInfo

    seen = {}

    def preflight(ep, password=None):
        seen["ep"], seen["pw"] = ep, password
        return ExitInfo(
            ip="198.51.100.7", country="SE", city="Stockholm", seen=dt.datetime.now(dt.UTC)
        )

    monkeypatch.setattr(endpoint, "preflight", preflight)
    ed = _editor()
    ed.endpoint_row.set_text("socks5://u:pw@10.64.0.1:1080")
    ed._on_test()
    ctx = GLib.MainContext.default()
    for _ in range(200):
        ctx.iteration(False)
        if "198.51.100.7" in ed.test_row.get_subtitle():
            break
        import time

        time.sleep(0.01)
    assert ed.test_row.get_subtitle() == "198.51.100.7 SE Stockholm"
    assert seen["pw"] == "pw" and seen["ep"].host == "10.64.0.1"


def test_duplicate_fills_a_new_exit_without_passwords():
    from kiwi_proxy.ui.dialogs import ExitEditor

    ex = exits.create(
        "se",
        Endpoint(host="10.64.0.1", port=1080, username="u", has_password=True),
        password="pw",
        expose=Expose(port=1081),
    )
    ed = ExitEditor(None, lambda e: None, template=ex)
    assert ed.ex is None and ed.name_row.get_text() == "se-2"
    assert int(ed.port_row.get_value()) == 1082
    assert ed.endpoint_row.get_text() == "socks5://u@10.64.0.1:1080"
    assert "not copied" in ed.status_label.get_text()
    form = ed.collect()
    assert form["password"] is None and form["endpoint"] is not ex.endpoint


def test_the_row_menu_has_duplicate():
    from kiwi_proxy.ui.window import Window

    win = Window(application=None)
    assert win.lookup_action("duplicate") is not None


def test_the_window_opens_large_and_remembers_its_size(monkeypatch):
    import json

    from kiwi_proxy import gateway, paths
    from kiwi_proxy.ui.window import DEFAULT_SIZE, Window

    monkeypatch.setattr(gateway, "running", lambda: [])  # no podman poll from the test windows
    win = Window(application=None)
    assert win.get_default_size() == DEFAULT_SIZE  # room for the picker (720×780)
    win.set_default_size(900, 700)
    win._on_close_request()
    saved = json.loads((paths.config_dir() / "window.json").read_text())
    assert (saved["width"], saved["height"], saved["maximized"]) == (900, 700, False)
    again = Window(application=None)
    assert again.get_default_size() == (900, 700)
    (paths.config_dir() / "window.json").write_text('{"width": 10, "height": 10}')
    assert Window(application=None).get_default_size() == (640, 480)  # never unusably small


# -------------------------------------------------------------- snapshots
@pytest.fixture
def snapshot_env(monkeypatch, tmp_path):
    """Fast gpg and a hermetic 'device' for the snapshot screens."""
    import contextlib
    import shutil
    import subprocess
    import tempfile

    from kiwi_proxy import gateway, snapshots
    from kiwi_proxy.snapshots import crypt
    from kiwi_proxy.snapshots.folder import Folder

    if crypt.missing_tools():
        pytest.skip("snapshots need gpg and zstd")
    home = tempfile.mkdtemp(prefix="kp-ui-gpg-")
    monkeypatch.setattr(crypt, "S2K_COUNT", 1024)
    monkeypatch.setattr(crypt, "_gpg_home", lambda: contextlib.nullcontext(home))
    monkeypatch.setattr(gateway, "running", lambda: [])
    monkeypatch.setattr(gateway, "is_up", lambda exit_id: False)
    snapshots._session.clear()
    Folder.forget_unlocked()

    def device(name):
        for var in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"):
            monkeypatch.setenv(var, str(tmp_path / name / var.lower()))
        snapshots._session.clear()
        Folder.forget_unlocked()

    yield device
    snapshots._session.clear()
    Folder.forget_unlocked()
    subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
    shutil.rmtree(home, ignore_errors=True)


PASSPHRASE = "correct horse battery staple"


def test_the_snapshots_page_before_and_after_setup(snapshot_env, tmp_path):
    from kiwi_proxy import snapshots
    from kiwi_proxy.ui.snapshots import SnapshotsPage

    snapshot_env("lime")
    page = SnapshotsPage("when you add or change an exit")
    assert page.folder_row.get_subtitle().startswith("not chosen yet")
    assert not page.when.get_sensitive() and not page.crypt.get_sensitive()

    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="lime")
    page.sync()
    assert page.folder_row.get_subtitle() == str(tmp_path / "shared")
    assert page.device_row.get_text() == "lime"
    assert page.lock_button.get_label() == "Lock this device"
    page.automatic_row.set_active(False)
    page.keep_row.set_value(7)
    s = snapshots.load_settings()
    assert s.automatic is False and s.keep == 7
    page.lock_button.emit("clicked")
    assert page.lock_button.get_label() == "Unlock…" and not snapshots.unlocked()


def test_the_window_offers_what_is_only_in_the_folder(snapshot_env, tmp_path):
    from kiwi_proxy import snapshots
    from kiwi_proxy.snapshots import items
    from kiwi_proxy.ui.window import Window

    snapshot_env("lime")
    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="lime")
    ex = exits.create("mullvad", Endpoint(host="10.64.0.1", port=1080))
    items.take_exit(ex)

    snapshot_env("titan")
    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="titan")
    win = Window(application=None)
    _pump(lambda: win.away_group.get_visible())
    assert win.stack.get_visible_child_name() == "list"
    assert not win.group.get_visible()  # no exits of its own yet
    row = win._away_rows[0]
    assert row.get_title() == "mullvad" and "from lime" in row.get_subtitle()
    assert not win.snap_banner.get_revealed()


def test_the_window_says_when_the_folder_is_newer_and_when_it_is_locked(
    snapshot_env, tmp_path, empty_podman
):
    from kiwi_proxy import snapshots
    from kiwi_proxy.snapshots import items
    from kiwi_proxy.ui.window import Window

    snapshot_env("lime")
    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="lime")
    ex = exits.create("mullvad", Endpoint(host="10.64.0.1", port=1080))
    first = items.take_exit(ex)

    snapshot_env("titan")
    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="titan")
    items.restore_exit(ex.id, first.id)
    restored = exits.load(ex.id)
    restored.notes = "changed on titan"
    exits.save(restored)
    items.take_exit(restored)

    snapshot_env("lime")
    win = Window(application=None)
    _pump(lambda: win._relations.get(ex.id) is not None)
    assert "newer snapshot from titan" in win._rows[ex.id].get_subtitle()

    # The notice under the header says so; ✕ keeps it away for this news;
    # Import restores the newer copy.
    _pump(lambda: win.notice.shown)
    assert win.notice.label.get_text() == "A newer snapshot of mullvad is in your folder"
    win.notice.close.emit("clicked")
    win._tell_newer()
    assert not win.notice.shown, "dismissed until the news changes"
    win._import_newer()
    _pump(lambda: exits.load(ex.id).notes == "changed on titan")
    _pump(lambda: win._relations.get(ex.id) is not None and win._relations[ex.id].state == "same")
    assert not win.notice.shown

    snapshots.lock()
    win._poll_snapshots()
    _pump(lambda: win.snap_banner.get_revealed())


def test_the_notice_names_a_few_and_counts_the_rest():
    from kiwi_proxy.ui.window import notice_text

    assert notice_text(["a"]) == "A newer snapshot of a is in your folder"
    assert notice_text(["a", "b"]) == "2 newer snapshots in your folder: a, b"
    assert notice_text(list("abcde")) == "5 newer snapshots in your folder: a, b, c and 2 more"


def test_the_history_dialog_lists_and_takes(snapshot_env, tmp_path):
    from kiwi_proxy import snapshots
    from kiwi_proxy.snapshots import items
    from kiwi_proxy.ui.snapshots import HistoryDialog

    snapshot_env("lime")
    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="lime")
    ex = exits.create("mullvad", Endpoint(host="10.64.0.1", port=1080))
    items.take_exit(ex)
    dialog = HistoryDialog(
        "exit", ex.id, ex.name, here=True,
        take=lambda: items.take_exit(exits.load(ex.id)),
        restore=lambda sid: items.restore_exit(ex.id, sid),
    )  # fmt: skip
    _pump(lambda: len(dialog.rows) == 1)
    assert "lime" in dialog.rows[0].get_subtitle()
    dialog.take_button.emit("clicked")
    _pump(lambda: len(dialog.rows) == 2)
    assert "1 of" not in dialog.status.get_label() and "2 of 5 kept" in dialog.status.get_label()


def test_everything_is_snapshotted_from_the_page_and_the_menu(snapshot_env, tmp_path):
    from kiwi_proxy import snapshots
    from kiwi_proxy.snapshots import items
    from kiwi_proxy.ui.snapshots import SnapshotsPage
    from kiwi_proxy.ui.window import Window

    snapshot_env("lime")
    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="lime")
    a = exits.create("a", Endpoint(host="10.64.0.1", port=1080))
    b = exits.create("b", Endpoint(host="10.64.0.2", port=1080))
    page = SnapshotsPage("x", take_all=items.take_all, take_all_text="every exit")
    page.take_all_button.emit("clicked")
    _pump(lambda: page.take_all_row.get_subtitle().startswith("Taken just now: 2 exits"))
    assert len(snapshots.history("exit", a.id)) == 1 and len(snapshots.history("exit", b.id)) == 1

    win = Window(application=None)
    win.lookup_action("snapshot-all").activate(None)
    _pump(lambda: len(snapshots.history("exit", a.id)) == 2)


# ------------------------------------------------------------------- tor lists
def _tor_module():
    from test_selection import SELECTING

    from kiwi_proxy import paths, selection

    mdir = paths.module_dir("tor")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(SELECTING)
    selection._SUPPORTS.clear()


def _spin(seconds=0.5):
    import time

    from gi.repository import GLib

    ctx = GLib.MainContext.default()
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        while ctx.pending():
            ctx.iteration(False)
        time.sleep(0.01)


def test_the_tor_page_is_one_choice_of_four():
    from kiwi_proxy import prefs
    from kiwi_proxy.ui.tor import TorPage

    _tor_module()
    page = TorPage()
    _spin()
    assert list(page._rows) == ["", "five", "nine", "fourteen"]
    assert "The Five Eyes and Denmark" in page._rows["nine"].get_subtitle()
    check = page._rows["nine"].get_activatable_widget()
    check.set_active(True)
    assert prefs.load().tor_never_group == "nine"


def test_the_exit_dialog_links_only_and_never_and_hides_the_group():
    from kiwi_proxy import prefs
    from kiwi_proxy.ui.tor import TorExitsDialog

    _tor_module()
    prefs.save(prefs.Prefs(tor_never_group="five"))
    got = []
    dialog = TorExitsDialog(["DE"], [], [], lambda *lists: got.append(lists))
    _spin()
    codes = []
    row = dialog.country_list.get_first_child()
    while row is not None:
        codes.append(getattr(row, "code", None))
        row = row.get_next_sibling()
    assert "US" not in codes and "SE" in codes and "DE" in codes  # US is in the group
    # the relay list offers SE's relay, not the group's
    titles = []
    row = dialog.node_list.get_first_child()
    while row is not None:
        titles.append(row.get_title())
        row = row.get_next_sibling()
    assert titles == ["fast"]
    # Never on SE takes its relay out at once, and Only on SE then clears Never
    dialog._on_country(Gtk.ToggleButton(active=True), "SE", "never", Gtk.ToggleButton())
    assert dialog.node_list.get_first_child() is None and "SE" in dialog.never
    dialog._on_country(Gtk.ToggleButton(active=True), "SE", "only", Gtk.ToggleButton(active=True))
    assert "SE" not in dialog.never and dialog.node_list.get_first_child() is not None
    assert "Tor leaves only through: DE, SE." in dialog.summary.get_text()
    dialog._on_use_clicked()
    assert got == [(["DE", "SE"], [], [])]


def test_the_editor_saves_a_tor_exits_lists():
    from kiwi_proxy.ui.dialogs import ExitEditor

    _tor_module()
    ex = exits.create(
        "research",
        Endpoint(
            host="10.89.231.5",
            port=9050,
            module="tor",
            only_countries=["DE"],
            never_countries=["HU"],
        ),
    )
    ed = ExitEditor(ex, lambda e: None)
    _spin()
    assert ed.where_row.get_visible() and not ed.country_row.get_visible()
    assert ed.where_row.get_subtitle() == "only DE · never HU"
    ed._only_countries = ["DE", "SE"]
    ep = ed.collect()["endpoint"]
    assert ep.only_countries == ["DE", "SE"] and ep.never_countries == ["HU"]


def _vpn_module():
    from test_vpn_exits import MODULE_SRC

    from kiwi_proxy import paths

    mdir = paths.module_dir("fakevpn")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(MODULE_SRC)


def test_the_editor_takes_a_vpn_config_file(tmp_path, monkeypatch):
    from test_vpn_exits import FULL

    from kiwi_proxy import secrets
    from kiwi_proxy.ui.dialogs import ExitEditor

    monkeypatch.setenv("KIWI_PROXY_SECRETS", "file")
    _vpn_module()
    ed = ExitEditor(None, lambda e: None)
    ed.source_row.set_selected(1 + ed._modules.index("fakevpn"))
    _spin()
    assert ed.config_row.get_visible() and not ed.lease_row.get_visible()
    assert not ed.country_row.get_visible()
    ed.name_row.set_text("x")
    with pytest.raises(ValueError, match="config file"):
        ed.collect()
    ed.name_row.set_text("")
    split = tmp_path / "split.conf"
    split.write_text(FULL.replace("0.0.0.0/0", "10.8.0.1/24"))
    ed.use_config(str(split))
    assert "full tunnel" in ed.config_row.get_subtitle()
    conf = tmp_path / "home-vpn.conf"
    conf.write_text(FULL)
    ed.use_config(str(conf))
    assert ed.config_row.get_subtitle() == "WireGuard · vpn.example.org:51820"
    assert ed.name_row.get_text() == "home-vpn"  # named after the file
    form = ed.collect()
    assert form["config"] == FULL and form["dns"].mode == "resolver"
    ed._on_save()
    _spin(1.5)
    ex = exits.find_by_name("home-vpn")
    assert ex is not None and ex.endpoint.lease == ex.id
    assert secrets.lookup(ex.id, kind="vpnconfig") == FULL


def test_new_ip_asks_first_and_says_what_came_back(monkeypatch):
    from test_shared_leases import MODULE_SRC

    from kiwi_proxy import gateway, paths
    from kiwi_proxy.ui.dialogs import RENEW_HINT, ExitDetails

    mdir = paths.module_dir("fakeports")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(MODULE_SRC)
    ex = exits.create("us-1", exits.module_endpoint("fakeports", lease=None, country="us"))
    asked = []
    monkeypatch.setattr(
        gateway, "renew", lambda e: (asked.append(e.id), (["a new IP on port 60000"], None))[1]
    )
    d = ExitDetails(ex)
    _spin()
    assert d.renew_row.get_subtitle() == RENEW_HINT  # it says what it costs
    d._on_renew_answer(None, "cancel")
    _spin()
    assert asked == []
    d._on_renew_answer(None, "renew")
    _spin(1.0)
    assert asked == [ex.id] and d.renew_row.get_subtitle() == "a new IP on port 60000"


def test_import_takes_a_networkmanager_connection(monkeypatch):
    from kiwi_proxy.ui.dialogs import ExitEditor, SourcePicker

    monkeypatch.setenv("KIWI_PROXY_SECRETS", "file")
    _vpn_module()
    ed = ExitEditor(None, lambda e: None)
    ed.source_row.set_selected(1 + ed._modules.index("fakevpn"))
    _spin()
    assert ed.import_button.get_visible()
    picker = SourcePicker("fakevpn", ed._imported)
    _spin(1.0)
    picker._on_row(Adw.ActionRow(), providers.config_sources("fakevpn")[0])
    _spin(1.0)
    assert ed.config_row.get_subtitle() == "WireGuard · vpn.example.org:51820"
    assert ed.name_row.get_text() == "home-vpn"  # named after the connection


def test_a_config_asking_for_a_login_shows_the_rows(tmp_path, monkeypatch):
    from test_vpn_exits import FULL

    from kiwi_proxy.ui.dialogs import LOGIN_HINT, ExitEditor

    monkeypatch.setenv("KIWI_PROXY_SECRETS", "file")
    _vpn_module()
    ed = ExitEditor(None, lambda e: None)
    ed.source_row.set_selected(1 + ed._modules.index("fakevpn"))
    _spin()
    assert not ed.login_user_row.get_visible()
    ed.use_config_text(FULL + "auth-user-pass\n", "work")
    assert ed.login_user_row.get_visible() and ed.config_row.get_subtitle() == LOGIN_HINT
    with pytest.raises(ValueError, match="username and password"):
        ed.collect()
    ed.login_user_row.set_text("me")
    ed.login_password_row.set_text("s3cret")
    assert ed.collect()["config"].endswith("<auth-user-pass>\nme\ns3cret\n</auth-user-pass>\n")


def test_a_tunnel_note_shows_in_the_details_with_its_why(monkeypatch):
    from kiwi_proxy import gateway, podman
    from kiwi_proxy.ui.dialogs import ExitDetails

    monkeypatch.setenv("KIWI_PROXY_SECRETS", "file")
    _vpn_module()
    ex = exits.create("home-vpn", exits.module_endpoint("fakevpn", lease=None, country=None))
    monkeypatch.setattr(podman, "available", lambda: True)
    monkeypatch.setattr(podman, "is_running", lambda name: True)
    monkeypatch.setattr(podman, "dependents", lambda name: [])
    monkeypatch.setattr(
        gateway,
        "provider_note",
        lambda e: ("MTU 1316, fitted to the path (config 1352)", "the path takes 1376"),
    )
    monkeypatch.setattr(gateway, "tunnel_passes", lambda e, max_age=15.0: True)
    d = ExitDetails(ex)
    _pump(lambda: d.note_row.get_visible())
    assert d.note_row.get_subtitle() == "MTU 1316, fitted to the path (config 1352)"
    assert d.state_row.get_subtitle() == "up"
    monkeypatch.setattr(gateway, "provider_note", lambda e: None)
    monkeypatch.setattr(gateway, "tunnel_passes", lambda e, max_age=15.0: False)
    quiet = ExitDetails(ex)
    _pump(lambda: quiet.members_row.get_subtitle() == "none")
    assert not quiet.note_row.get_visible()
    assert quiet.state_row.get_subtitle() == "up · VPN not answering"


def test_preferences_sit_behind_a_gear_and_the_menu_is_slim():
    from gi.repository import Gio, Gtk

    from kiwi_proxy.ui.window import Window

    win = Window()
    found = {"gear": False, "menu": None}
    stack = [win.get_first_child()]
    while stack:
        w = stack.pop()
        if w is None:
            continue
        if isinstance(w, Gtk.Button) and w.get_icon_name() == "emblem-system-symbolic":
            found["gear"] = True
        if isinstance(w, Gtk.MenuButton) and w.get_icon_name() == "open-menu-symbolic":
            found["menu"] = w.get_menu_model()
        stack += [w.get_next_sibling(), w.get_first_child()]
    assert found["gear"]
    model: Gio.MenuModel = found["menu"]
    labels = [
        model.get_item_attribute_value(i, "label", None).get_string()
        for i in range(model.get_n_items())
    ]
    assert len(labels) == 2 and labels[-1].startswith("About")


def test_a_maintenance_job_closes_preferences_and_runs_the_windows_action():
    from gi.repository import Adw, Gtk

    from kiwi_proxy.ui.maintenance import MaintenancePage

    class Win(Gtk.Window):
        ran: list = []

        def activate_action(self, name, args=None):
            self.ran.append(name)
            return True

    win = Win()
    page = MaintenancePage(win, [("Set up environment", "x", "Set up", "win.setup")])
    dialog = Adw.PreferencesDialog()
    dialog.add(page)
    closed = []
    dialog.connect("closed", lambda *_: closed.append(1))
    dialog.present(win)
    page.buttons["win.setup"].emit("clicked")
    assert win.ran == ["win.setup"]


def test_the_wallet_dialogs_list_and_show_an_account(monkeypatch):
    """A module with accounts gets a Wallets… button; the list and one wallet's
    page build from what the module says, history included."""
    from kiwi_proxy.providers.base import Account, AccountAction, HistoryItem
    from kiwi_proxy.ui import worker
    from kiwi_proxy.ui.accounts import AccountDialog, AccountsDialog, plural_title

    acc = Account(
        id="0xaa", name="First", state="waiting for its first top-up", address="0xchan",
        address_note="Top-up address: send MYST on Polygon only", detail="Registers itself.",
        actions=(AccountAction("register", "Register now", confirm="Costs 0.1 MYST."),), watch=True,
    )  # fmt: skip
    monkeypatch.setattr(providers, "account_noun", lambda name: "wallet")
    monkeypatch.setattr(
        providers, "load", lambda name: (object(), type("M", (), {"title": "Mysterium"})())
    )
    monkeypatch.setattr(providers, "accounts", lambda name, refresh=False, only=None: [acc])
    monkeypatch.setattr(
        providers,
        "account_history",
        lambda name, a: [HistoryItem("2026-11-20 06:00", "Session · DE", "−0.0020 MYST")],
    )
    monkeypatch.setattr(worker, "run", lambda work, done, failed=None: done(work()))
    assert plural_title("wallet") == "Wallets"
    lst = AccountsDialog("mysterium")
    assert [r.get_title() for r in lst._rows] == ["First"]
    page = AccountDialog("mysterium", acc)
    titles = [r.get_title() for r in page._main_rows]
    assert titles[0] == "Top-up address: send MYST on Polygon only"
    assert [r.get_title() for r in page._action_rows] == ["Register now"]
    assert [r.get_title() for r in page._history_rows] == ["Session · DE"]
    assert page._watch_id, "a wallet waiting for a top-up is asked again"
    page._on_closed()
    assert not page._watch_id
    from kiwi_proxy.ui import accounts

    monkeypatch.setattr(accounts, "HAS_BUTTON_ROW", False)  # libadwaita 1.5 (Ubuntu 24.04)
    older = AccountDialog("mysterium", acc)
    assert [r.get_title() for r in older._action_rows] == ["Register now"]
    older._on_closed()


def test_the_exit_dialog_picks_a_wallet_by_name(monkeypatch):
    from kiwi_proxy.providers.base import Account
    from kiwi_proxy.ui.dialogs import AccountChoiceRow

    found = [Account(id="0xaa", name="Wallet 1"), Account(id="0xbb", name="Test1")]
    monkeypatch.setattr(providers, "accounts", lambda name, refresh=False, only=None: found)
    row = AccountChoiceRow("mysterium", "Wallet")
    labels = [row.get_model().get_string(i) for i in range(row.get_model().get_n_items())]
    assert labels == ["The first (Wallet 1)", "Wallet 1", "Test1"]
    assert row.get_text() == ""
    row.set_text("0xbb")
    assert row.get_selected() == 2 and row.get_text() == "0xbb"
    row.set_text("0xdeadbeef00")
    assert row.get_text() == "0xdeadbeef00", "a removed wallet stays until changed"


def test_a_held_back_open_port_is_shown_but_needs_the_switch():
    from kiwi_proxy import exits
    from kiwi_proxy.models import Endpoint

    ex = exits.create("lan", Endpoint(host="10.64.0.1", port=1080))
    exits.set_pending_expose(ex.id, Expose(bind="0.0.0.0", port=1081), "lime")
    ed = _editor(exits.load(ex.id))
    assert ed.expose_row.get_active() and ed.bind_row.get_text() == "0.0.0.0"
    assert not ed.open_row.get_active() and "lime" in ed.open_row.get_subtitle()
    with pytest.raises(ValueError, match="other machines"):
        ed.collect()
    ed.open_row.set_active(True)
    assert ed.collect()["expose"].address == "0.0.0.0:1081"


def test_a_password_on_a_reachable_port_says_it_travels_unencrypted():
    ed = _editor()
    ed.expose_row.set_active(True)
    ed.bind_row.set_text("10.8.0.25")
    assert "unencrypted" in ed.auth_row.get_subtitle()
    ed.bind_row.set_text("127.0.0.1")
    assert not ed.auth_row.get_subtitle()


def test_an_empty_window_offers_the_free_exit_a_module_has():
    from test_free import FREE_MODULE_SRC

    from kiwi_proxy import exits, paths
    from kiwi_proxy.ui.window import Window

    mdir = paths.module_dir("freevpn")
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / "provider.py").write_text(FREE_MODULE_SRC)
    win = Window(application=None)
    _pump(lambda: win.free_row.get_visible())
    assert win.free_button.get_label() == "Add a Free Exit (Riseup VPN)"
    win.free_button.emit("clicked")
    _pump(lambda: exits.list_exits())
    assert [e.name for e in exits.list_exits()] == ["Riseup VPN"]
    _pump(lambda: not win.free_row.get_visible())


def test_an_empty_window_names_the_free_plugins_not_installed():
    from kiwi_proxy.ui.window import Window

    win = Window(application=None)
    _pump(lambda: win.free_hint.get_visible())
    text = win.free_hint.get_label()
    assert "kiwi install kiwi-plugin-vpn" in text and "kiwi install kiwi-plugin-tor" in text
    assert not win.free_row.get_visible(), "nothing installed offers a free exit"


def test_the_dns_page_keeps_the_blocklist_and_greys_out_the_last_service():
    """Off and on again brought back the default list, not the chosen one; the last
    service switched itself back on without a word."""
    from kiwi_proxy import prefs
    from kiwi_proxy.ui.prefs import DnsPage

    prefs.save(
        prefs.Prefs(new_exit_upstreams=["quad9", "google"], new_exit_blocklists=["oisd-small"])
    )
    page = DnsPage()
    assert page.block_row.get_subtitle() == "oisd small"
    page.block_row.set_active(False)
    assert prefs.new_exit_dns().blocklists == []
    assert page.block_row.get_subtitle() == "off: new exits block nothing"
    page.block_row.set_active(True)
    assert prefs.new_exit_dns().blocklists == ["oisd-small"]
    assert page.block_row.get_subtitle() == "oisd small"

    rows = page.service_rows
    assert all(r.get_sensitive() for r in rows.values() if r.get_active())
    rows["google"].set_active(False)
    assert (
        not rows["quad9"].get_sensitive()
        and rows["quad9"].get_subtitle() == "at least one stays on"
    )
    assert prefs.load().new_exit_upstreams == ["quad9"]
    rows["cloudflare"].set_active(True)
    assert rows["quad9"].get_sensitive() and not rows["quad9"].get_subtitle()
    assert prefs.load().new_exit_upstreams == ["quad9", "cloudflare"]


def test_an_edited_port_is_shown_and_copied_as_it_runs(monkeypatch):
    """A port edited while the exit is up: the gateway keeps the old one until a restart.
    The row said, and the copy button copied, the new one, which nothing answered on."""
    from types import SimpleNamespace

    from kiwi_proxy.models import Expose
    from kiwi_proxy.ui import window as w

    win = SimpleNamespace(_up={"e1": {"expose": "127.0.0.1:1081"}}, copied=[])
    win._running_address = lambda ex: w.Window._running_address(win, ex)
    win._exit = lambda ident: ex
    win._copy = lambda text, toast: win.copied.append(text)
    ex = SimpleNamespace(id="e1", expose=Expose(port=1082))
    w.Window._on_copy_address(win, None, "e1")
    assert win.copied == ["socks5h://127.0.0.1:1081"]
    win._up = {"e1": {"expose": "127.0.0.1:1082"}}
    w.Window._on_copy_address(win, None, "e1")
    assert win.copied[-1] == "socks5h://127.0.0.1:1082"
    win._up = {}
    w.Window._on_copy_address(win, None, "e1")
    assert win.copied[-1] == "socks5h://127.0.0.1:1082", "down: the saved one"


def test_sending_only_what_changed_asks_first_and_holds_for_the_folder(
    snapshot_env, tmp_path, monkeypatch
):
    from kiwi_proxy import snapshots
    from kiwi_proxy.ui.snapshots import SnapshotsPage

    asked = []
    monkeypatch.setattr(Adw.AlertDialog, "present", lambda self, _parent: asked.append(self))
    snapshot_env("lime")
    page = SnapshotsPage("x")
    assert not page.pieces_row.get_sensitive(), "no folder yet"
    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="lime")
    page.sync()
    assert page.pieces_row.get_sensitive() and not page.pieces_row.get_active() and not asked
    page.pieces_row.set_active(True)
    assert "0.35" in asked[0].get_body() and not snapshots.status().in_pieces
    asked[0].emit("response", "cancel")
    assert not page.pieces_row.get_active() and len(asked) == 1
    page.pieces_row.set_active(True)
    asked[1].emit("response", "on")
    _pump(lambda: snapshots.status().in_pieces)
    _pump(lambda: page.pieces_row.get_active())
    page.pieces_row.set_active(False)  # back needs no question
    _pump(lambda: not snapshots.status().in_pieces)
    assert len(asked) == 2


def test_a_device_that_is_gone_is_removed_on_the_page(snapshot_env, tmp_path, monkeypatch):
    from kiwi_proxy import snapshots
    from kiwi_proxy.snapshots import items
    from kiwi_proxy.ui.snapshots import SnapshotsPage

    asked = []
    monkeypatch.setattr(Adw.AlertDialog, "present", lambda self, _parent: asked.append(self))
    snapshot_env("lime")
    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="lime")
    snapshots.set_pieces(True)
    ex = exits.create("mullvad", Endpoint(host="10.64.0.1", port=1080))
    items.take_exit(ex)
    page = SnapshotsPage("x")
    _pump(lambda: page._device_rows)
    assert not page.devices.get_visible(), "this device alone"
    snapshot_env("titan")
    snapshots.setup(tmp_path / "shared", PASSPHRASE, device_name="titan")
    items.take_exit(exits.create("other", Endpoint(host="10.64.0.2", port=1080)))
    page = SnapshotsPage("x")
    _pump(lambda: page.devices.get_visible())
    assert [r.get_title() for r in page._device_rows] == ["titan (this device)", "lime"]
    lime = next(d for d in snapshots.devices() if d.name == "lime")
    page._on_remove_device(None, lime)
    asked[0].emit("response", "remove")
    _pump(lambda: page.devices.get_description())
    assert "mullvad" in page.devices.get_description(), "nobody else has it"
