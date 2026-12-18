"""Dialogs: add or edit an exit, show what an exit is, and the provider modules."""

from __future__ import annotations

import os
import re

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gdk, GLib, Gtk  # noqa: E402

from .. import (  # noqa: E402
    dns,
    endpoint,
    exits,
    gateway,
    paths,
    podman,
    prefs,
    providers,
    secrets,
    selection,
)
from ..models import DnsConfig, Lease  # noqa: E402
from . import worker  # noqa: E402
from .help import explain  # noqa: E402

SOCKS_AUTH = (
    ("inject", "Add the exit's credentials (default)"),
    ("passthrough", "Pass a client's own through (Tor Browser)"),
)
BLOCKLIST_LABELS = {
    "oisd-big": ("Ads, trackers, malware", "oisd big — the full list"),
    "oisd-small": ("Ads and trackers, lighter", "oisd small — fewer false positives"),
    "oisd-nsfw": ("Adult content", "oisd nsfw"),
}
SOCKS5 = "SOCKS5 endpoint"
DIRECT = "Direct (no proxy)"
_UPSTREAM_LABELS = {
    "quad9": "Quad9 · blocks malware",
    "cloudflare": "Cloudflare",
    "mullvad": "Mullvad",
    "google": "Google",
}


SERVICE_HINTS = {"quad9": "blocks malware", "mullvad": "no logs"}
CONFIG_HINT = "a WireGuard .conf or an OpenVPN .ovpn"
RENEW_HINT = "uses one IP from your balance"
LOGIN_HINT = "asks for a username and password: below"


RESOLVE_MODES = [("resolver", "A resolver in the gateway"), ("remote", "The exit itself")]


def service_label(name: str) -> str:
    return _UPSTREAM_LABELS.get(name, name.title()).split(" · ")[0]


def _resolve_label(dns_cfg) -> str:
    """Where an exit's names resolve, in a few words."""
    if dns_cfg.mode == "remote":
        return "the exit itself"
    names = [service_label(n) for n in dns_cfg.services]
    return names[0] if len(names) == 1 else f"the fastest of {', '.join(names)}"


ANY_COUNTRY = "Any country"
ANY_LEASE = "(the provider's choice)"
FIRST_HOST_PORT = 1081


def proxy_url(ex) -> str:
    """What to paste into an application: socks5h, so names go to the exit too."""
    user = f"{ex.expose.username}@" if ex.expose and ex.expose.username else ""
    return f"socks5h://{user}{ex.expose.address}" if ex.expose else ""


def endpoint_text(ep) -> str:
    """The endpoint as the editor shows it: never with its password."""
    user = f"{ep.username}@" if ep.username else ""
    return f"socks5://{user}{ep.host}:{ep.port}"


def next_host_port() -> int:
    taken = {e.expose.port for e in exits.list_exits() if e.expose}
    port = FIRST_HOST_PORT
    while port in taken:
        port += 1
    return port


def _combo(title: str, labels: list[str], selected: int = 0, subtitle: str = "") -> Adw.ComboRow:
    row = Adw.ComboRow(title=title, subtitle=subtitle)
    row.set_model(Gtk.StringList.new(labels))
    row.set_selected(selected)
    return row


def _row(title: str, subtitle: str, *, copy: str | None = None, toast=None) -> Adw.ActionRow:
    row = Adw.ActionRow(use_markup=False, title=title, subtitle=subtitle or "—")
    row.add_css_class("property")
    if copy:
        button = Gtk.Button(
            icon_name="edit-copy-symbolic", valign=Gtk.Align.CENTER, tooltip_text="Copy"
        )
        button.add_css_class("flat")

        def on_copy(*_a) -> None:
            Gdk.Display.get_default().get_clipboard().set(copy)
            if toast:
                toast(f"Copied {copy}")

        button.connect("clicked", on_copy)
        row.add_suffix(button)
    return row


def _dialog_header(primary: str, on_primary) -> tuple[Adw.HeaderBar, Gtk.Button, Gtk.Button]:
    header = Adw.HeaderBar(show_end_title_buttons=False, show_start_title_buttons=False)
    cancel = Gtk.Button(label="Cancel")
    header.pack_start(cancel)
    button = Gtk.Button(label=primary)
    button.add_css_class("suggested-action")
    button.connect("clicked", on_primary)
    header.pack_end(button)
    return header, cancel, button


class AccountChoiceRow(Adw.ComboRow):
    """Which of a module's accounts an exit uses (Mysterium: its wallet), by
    name; the first entry is the module's default. get_text/set_text give and
    take the account's id, like the option rows typed into."""

    def __init__(self, module: str, title: str) -> None:
        super().__init__(title=title, use_subtitle=False)
        self._module = module
        self._load()
        manage = Gtk.Button(label="Manage…", valign=Gtk.Align.CENTER)
        manage.add_css_class("flat")
        manage.connect("clicked", self._on_manage)
        self.add_suffix(manage)

    def _load(self) -> None:
        try:
            found = providers.accounts(self._module)
        except providers.ProviderError:
            found = []
        first = found[0].name if found else "none yet"
        self._ids = [""] + [a.id for a in found]
        self._labels = [f"The first ({first})"] + [a.name for a in found]
        self._refresh()

    def _on_manage(self, *_a) -> None:
        from .accounts import AccountsDialog

        def changed(*_x) -> None:
            kept = self.get_text()
            self._load()
            self.set_text(kept)

        AccountsDialog(self._module, on_changed=changed).present(self)

    def _refresh(self) -> None:
        self.set_model(Gtk.StringList.new(self._labels))

    def set_text(self, value: str) -> None:
        value = (value or "").strip().lower()
        if value and value not in self._ids:
            self._ids.append(value)  # a removed one stays visible until changed
            self._labels.append(f"{value[:6]}…{value[-4:]} (not found)")
            self._refresh()
        self.set_selected(self._ids.index(value) if value in self._ids else 0)

    def get_text(self) -> str:
        i = self.get_selected()
        return self._ids[i] if 0 <= i < len(self._ids) else ""


class ExitEditor(Adw.Dialog):
    """Add an exit (`ex` None) or change one. Everything is checked the way the CLI
    checks it (exits.make_expose, endpoint.parse) before anything is saved.
    `template` fills a new exit from an existing one (Duplicate); passwords are
    not copied."""

    def __init__(self, ex, on_saved, *, template=None) -> None:
        super().__init__(
            title="New exit" if ex is None else f"Edit {ex.name}",
            content_width=600,
            content_height=720,
        )
        self.ex = ex
        self._on_saved = on_saved
        self._modules = providers.discover()
        self._leases: list[str | None] = [None]

        page = Adw.PreferencesPage()

        # ------------------------------------------------------------ upstream
        upstream = Adw.PreferencesGroup(title="Upstream", description="Where the traffic leaves")
        explain(
            upstream,
            "A SOCKS5 you were given (user, password, host, port), or one a provider "
            "module produces: Tor, a VPN, 9proxy, Mysterium.",
            app="kiwi-proxy",
        )
        self.name_row = Adw.EntryRow(title="Name")
        upstream.add(self.name_row)
        # Direct goes last, so a module keeps its place (1 + its index).
        self.source_row = _combo("Source", [SOCKS5, *self._modules, DIRECT])
        self.source_row.connect("notify::selected", self._on_source)
        upstream.add(self.source_row)
        self.endpoint_row = Adw.EntryRow(title="Endpoint (socks5://user:pass@host:port)")
        upstream.add(self.endpoint_row)
        # The module's exit — a Mysterium provider, a gluetun server — chosen in a
        # picker that lists every one with search and filters (LeasePicker).
        self._lease: str | None = None
        self.lease_row = Adw.ActionRow(title="Exit", subtitle=ANY_LEASE, use_markup=False)
        self.lease_row.set_subtitle_lines(0)
        self.lease_copy = Gtk.Button(
            icon_name="edit-copy-symbolic",
            valign=Gtk.Align.CENTER,
            tooltip_text="Copy the id",
            visible=False,
        )
        self.lease_copy.add_css_class("flat")
        self.lease_copy.connect("clicked", self._copy_lease)
        self.lease_row.add_suffix(self.lease_copy)
        self.lease_button = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
        self.lease_button.connect("clicked", self._on_choose_lease)
        self.lease_row.add_suffix(self.lease_button)
        self.lease_row.set_activatable_widget(self.lease_button)
        upstream.add(self.lease_row)
        # A module with an account (9proxy): whether it is set, and the way to set it.
        self.account_row = Adw.ActionRow(title="Account", use_markup=False, visible=False)
        self.account_button = Gtk.Button(label="Set…", valign=Gtk.Align.CENTER)
        self.account_button.connect("clicked", self._on_account)
        self.account_row.add_suffix(self.account_button)
        upstream.add(self.account_row)
        # The module says where it can exit (Tor relays, Mysterium providers, with
        # counts); a module that cannot say gets every country there is.
        self.country_row = Adw.ComboRow(title="Country", subtitle="any", enable_search=True)
        self._countries: list[str | None] = [None]
        self.country_row.set_model(Gtk.StringList.new([ANY_COUNTRY]))
        self.country_row.set_expression(  # so typing filters the list
            Gtk.PropertyExpression.new(Gtk.StringObject, None, "string")
        )
        self.country_row.connect("notify::selected", self._on_country)
        upstream.add(self.country_row)
        # What else the module lets an exit choose by (9proxy: state, city, zip
        # code, plan): one row each, made when the source is chosen.
        self._upstream = upstream
        self._option_rows: dict[str, Gtk.Widget] = {}  # EntryRow, or AccountChoiceRow
        # A module that takes lists (Tor): Only and Never countries and relays,
        # chosen in their own dialog instead of the one-country row.
        self._only_countries: list[str] = []
        self._only_nodes: list[str] = []
        self._never_countries: list[str] = []
        self.where_row = Adw.ActionRow(title="Exits through", use_markup=False, visible=False)
        self.where_row.set_subtitle_lines(0)
        where_button = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
        where_button.connect("clicked", self._on_choose_where)
        self.where_row.add_suffix(where_button)
        self.where_row.set_activatable_widget(where_button)
        upstream.add(self.where_row)
        # A module that takes a config of its own (a VPN): the WireGuard or
        # OpenVPN file, checked by the module when chosen.
        self._config_text: str | None = None
        self.config_row = Adw.ActionRow(
            title="Config", subtitle=CONFIG_HINT, use_markup=False, visible=False
        )
        self.config_row.set_subtitle_lines(0)
        self.import_button = Gtk.Button(
            label="Import…",
            valign=Gtk.Align.CENTER,
            tooltip_text="a connection NetworkManager has",
            visible=False,
        )
        self.import_button.connect("clicked", self._on_import)
        self.config_row.add_suffix(self.import_button)
        config_button = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
        config_button.connect("clicked", self._on_choose_config)
        self.config_row.add_suffix(config_button)
        self.config_row.set_activatable_widget(config_button)
        upstream.add(self.config_row)
        # A config that asks for a username and password (most providers' OpenVPN).
        self._config_raw: str | None = None
        self.login_user_row = Adw.EntryRow(title="VPN username", visible=False)
        upstream.add(self.login_user_row)
        self.login_password_row = Adw.PasswordEntryRow(title="VPN password", visible=False)
        upstream.add(self.login_password_row)
        self.test_row = Adw.ActionRow(
            title="Test the upstream", subtitle="ask what the world sees through it"
        )
        self.test_button = Gtk.Button(label="Test", valign=Gtk.Align.CENTER)
        self.test_button.connect("clicked", self._on_test)
        self.test_row.add_suffix(self.test_button)
        upstream.add(self.test_row)
        page.add(upstream)

        # ---------------------------------------------------------------- host
        host = Adw.PreferencesGroup(title="On this computer")
        explain(
            host,
            "Offer the exit as a SOCKS5 port, for a browser or any other application on "
            "this computer. Its traffic still leaves only through the exit.",
            app="kiwi-proxy",
            anchor="exits-for-host-applications",
        )
        self.expose_row = Adw.SwitchRow(title="Offer a SOCKS5 port")
        self.expose_row.connect("notify::active", self._refresh)
        host.add(self.expose_row)
        self.bind_row = Adw.EntryRow(title="Address")
        self.bind_row.set_text("127.0.0.1")
        self.bind_row.connect("changed", self._refresh)
        host.add(self.bind_row)
        self.port_row = Adw.SpinRow.new_with_range(1, 65535, 1)
        self.port_row.set_title("Port")
        self.port_row.set_value(next_host_port())
        host.add(self.port_row)
        self.auth_row = Adw.SwitchRow(title="Require a password")
        self.auth_row.connect("notify::active", self._refresh)
        host.add(self.auth_row)
        self.user_row = Adw.EntryRow(title="User")
        host.add(self.user_row)
        self.password_row = Adw.PasswordEntryRow(title="Password")
        host.add(self.password_row)
        self.open_row = Adw.SwitchRow(
            title="Open to other machines without a password",
            subtitle="anyone who can reach this address can use the exit",
        )
        host.add(self.open_row)
        page.add(host)

        # ----------------------------------------------------------------- dns
        dns_group = Adw.PreferencesGroup(title="DNS and ad-blocking")
        explain(
            dns_group,
            "Where names are resolved: by the exit itself (what Tor needs for .onion), or "
            "by a resolver in the gateway that asks a DNS-over-HTTPS service through the "
            "exit. The ad-blocking lists apply either way, for containers on the exit and "
            "for socks5h on the SOCKS5 port alike.",
            app="kiwi-proxy",
            anchor="dns",
        )
        self.resolve_row = _combo("Resolve names through", [label for _m, label in RESOLVE_MODES])
        self.resolve_row.connect("notify::selected", self._refresh)
        dns_group.add(self.resolve_row)
        # The services the gateway's resolver may ask: it asks the fastest that
        # answers, so one that is down costs nothing.
        self.service_rows: dict[str, Adw.SwitchRow] = {}
        for name in dns.SERVICE_ORDER:
            row = Adw.SwitchRow(title=service_label(name), subtitle=SERVICE_HINTS.get(name, ""))
            row.set_active(name in prefs.new_exit_dns().services)
            dns_group.add(row)
            self.service_rows[name] = row
        self.list_rows: dict[str, Adw.SwitchRow] = {}
        for name in dns.BLOCKLISTS:
            title, subtitle = BLOCKLIST_LABELS.get(name, (name, ""))
            row = Adw.SwitchRow(title=title, subtitle=subtitle)
            row.set_active(name in prefs.new_exit_dns().blocklists)
            dns_group.add(row)
            self.list_rows[name] = row
        page.add(dns_group)

        advanced = Adw.PreferencesGroup(title="Advanced")
        self.socks_row = _combo(
            "Client credentials",
            [label for _k, label in SOCKS_AUTH],
            subtitle="pass through for Tor Browser's circuits",
        )
        advanced.add(self.socks_row)
        page.add(advanced)

        self.status = Adw.PreferencesGroup()
        self.status_label = Gtk.Label(wrap=True, xalign=0, visible=False)
        self.status_label.add_css_class("error")
        self.status.add(self.status_label)
        page.add(self.status)

        header, cancel, self.save_button = _dialog_header(
            "Add" if ex is None else "Save", self._on_save
        )
        cancel.connect("clicked", lambda *_: self.close())

        view = Adw.ToolbarView()
        view.add_top_bar(header)
        view.set_content(page)
        self.set_child(view)

        if ex is not None:
            self._load(ex)
        elif template is not None:
            self._load(template)
            self.name_row.set_text(f"{template.name}-2")
            self.port_row.set_value(next_host_port())
            self.password_row.set_title("Password")
            if template.endpoint.has_password or (template.expose and template.expose.username):
                self._say("Passwords are not copied: type them again.", error=False)
        self._on_source()

    # ------------------------------------------------------------- the form
    @property
    def module(self) -> str | None:
        i = self.source_row.get_selected()
        return self._modules[i - 1] if 0 < i <= len(self._modules) else None

    @property
    def direct(self) -> bool:
        return self.source_row.get_selected() == len(self._modules) + 1

    def _load(self, ex) -> None:
        self.name_row.set_text(ex.name)
        if ex.endpoint.module in self._modules:
            self.source_row.set_selected(1 + self._modules.index(ex.endpoint.module))
            self._set_lease(ex.endpoint.lease)
        elif ex.endpoint.direct:
            self.source_row.set_selected(len(self._modules) + 1)
        else:
            self.endpoint_row.set_text(endpoint_text(ex.endpoint))
        self._want_country = (ex.endpoint.country or "").upper() or None
        self._select_country(self._want_country)
        self._only_countries = list(ex.endpoint.only_countries) or (
            [self._want_country] if self._want_country else []
        )
        self._only_nodes = list(ex.endpoint.only_nodes)
        self._never_countries = list(ex.endpoint.never_countries)
        self._show_where()
        if ex.expose:
            self.expose_row.set_active(True)
            self.bind_row.set_text(ex.expose.bind)
            self.port_row.set_value(ex.expose.port)
            if ex.expose.username:
                self.auth_row.set_active(True)
                self.user_row.set_text(ex.expose.username)
                self.password_row.set_title("Password (empty: keep the stored one)")
            elif not ex.expose.loopback:
                self.open_row.set_active(True)
        elif held := exits.pending_expose(ex.id):
            # Restored from another device, open to the network: shown, but off
            # until the switch below is turned on here.
            exp, device = held
            self.expose_row.set_active(True)
            self.bind_row.set_text(exp.bind)
            self.port_row.set_value(exp.port)
            self.open_row.set_subtitle(
                f"was open on {device or 'another device'}; confirm for this one"
            )
        self.resolve_row.set_selected([m for m, _l in RESOLVE_MODES].index(ex.dns.mode))
        for name, row in self.service_rows.items():
            row.set_active(name in ex.dns.services)
        for name, row in self.list_rows.items():
            row.set_active(name in ex.dns.blocklists)
        self.socks_row.set_selected([k for k, _l in SOCKS_AUTH].index(ex.socks_auth))

    def _show_options(self, module: str | None) -> None:
        kept = {k: r.get_text() for k, r in self._option_rows.items()}
        for row in self._option_rows.values():
            self._upstream.remove(row)
        self._option_rows = {}
        saved = self.ex.endpoint.options if self.ex and self.ex.endpoint.module == module else {}
        account_key = (
            getattr(providers.get_provider(module), "account_option", None)
            if (providers.has_accounts(module))
            else None
        )
        for opt in providers.exit_options(module):
            if opt.key == account_key:
                # A wallet is chosen by its name from a list, not by an id.
                row = AccountChoiceRow(module, opt.title)
                row.set_text(kept.get(opt.key) or saved.get(opt.key, ""))
                if opt.help:
                    row.set_tooltip_text(opt.help)
                self._upstream.add(row)
                self._option_rows[opt.key] = row
                continue
            row = Adw.EntryRow(title=opt.title)
            row.set_text(kept.get(opt.key) or saved.get(opt.key, ""))
            if opt.help:
                row.set_tooltip_text(opt.help)
            if opt.kind == "choice":
                # Picked from the module's own list; the id can be typed too.
                choose = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
                choose.connect("clicked", self._on_choose_option, opt, row)
                row.add_suffix(choose)
            self._upstream.add(row)
            self._option_rows[opt.key] = row

    def _on_choose_option(self, _button, opt, row) -> None:
        LeasePicker(
            self.module,
            self.country,
            row.get_text().strip() or None,
            lambda picked, _lease: row.set_text(picked or ""),
            choices=(opt.key, opt.title),
        ).present(self)

    def _show_account(self, module: str | None) -> None:
        state = providers.account_state(module)
        self.account_row.set_visible(state is not None)
        if state is not None:
            self.account_row.set_subtitle(state[1])
            if providers.has_accounts(module):
                # The account row is the option's own (AccountChoiceRow, with Manage…).
                self.account_row.set_visible(False)
            else:
                self.account_row.set_title("Account")
                self.account_button.set_label("Change…" if state[0] else "Set…")

    def _on_account(self, *_args) -> None:
        module = self.module
        if providers.has_accounts(module):
            from .accounts import AccountsDialog

            AccountsDialog(module, on_changed=lambda *_a: self._show_account(module)).present(self)
            return
        ModuleConfigDialog(module, lambda *_a: self._show_account(module)).present(self)

    def _on_source(self, *_args) -> None:
        module = self.module
        lists = selection.supports(module)
        config = providers.takes_config(module)
        self.endpoint_row.set_visible(module is None and not self.direct)
        # A module that hands out its own leases (9proxy's ports) has nothing to choose.
        self.lease_row.set_visible(
            module is not None and not lists and not config and not providers.assigns_leases(module)
        )
        self._show_account(module)
        self._show_options(module)
        self.lease_row.set_title(_noun_of(module).capitalize())
        self.country_row.set_visible(module is not None and not lists and not config)
        self.config_row.set_visible(config)
        self.import_button.set_visible(
            config and callable(getattr(providers.get_provider(module), "config_sources", None))
        )
        if config and self._config_text is None:
            kept = self.ex is not None and self.ex.endpoint.module == module
            self.config_row.set_subtitle(
                "kept; choose another to replace it" if kept else CONFIG_HINT
            )
        self.where_row.set_visible(lists)
        self._show_where()
        # Another module's exit means nothing here; the edited exit's own is kept.
        own = self.ex.endpoint.lease if self.ex and self.ex.endpoint.module == module else None
        if self._lease != own:
            self._set_lease(own)
        self._load_countries()
        self._refresh()

    @property
    def country(self) -> str | None:
        """The chosen country code, or None for any."""
        index = self.country_row.get_selected()
        return self._countries[index] if 0 <= index < len(self._countries) else None

    def _select_country(self, code: str | None) -> None:
        self.country_row.set_selected(self._countries.index(code) if code in self._countries else 0)

    def _load_countries(self) -> None:
        """The module's countries, off the main thread (Tor asks its directory,
        Mysterium its discovery service); the choice made so far is kept."""
        module = self.module
        if not module:
            return
        generation = self._country_generation = getattr(self, "_country_generation", 0) + 1

        def work():
            prov, manifest = providers.load(module)
            return providers.countries_for(prov, ctx := providers.context_for(module, manifest)), (
                bool(getattr(prov, "countries", lambda _c: [])(ctx))
            )

        def done(result) -> None:
            if generation != self._country_generation or self.module != module:
                return
            found, own = result
            # Keep the country chosen so far, or the edited exit's — read now, not
            # when the module was asked: _load sets the exit's after the source.
            want = self.country or getattr(self, "_want_country", None)
            self._countries = [None, *(c.code.upper() for c in found)]
            self.country_row.set_model(Gtk.StringList.new([ANY_COUNTRY, *(c.label for c in found)]))
            self._select_country(want.upper() if want else None)
            self.country_row.set_subtitle(
                f"{len(found)} the module has exits in" if own else "where the exit should be"
            )

        def failed(exc: Exception) -> None:
            if generation == self._country_generation:
                self.country_row.set_subtitle(f"module: {exc}")

        worker.run(work, done, failed)

    def _on_country(self, *_args) -> None:
        pass  # the picker asks the module for the country chosen when it opens

    def _set_lease(self, lease_id: str | None, lease: Lease | None = None) -> None:
        """What the picker chose (or the edited exit has): the id kept for the
        endpoint, and the row says which it is."""
        self._lease = lease_id or None
        self.lease_row.set_tooltip_text(lease_id or "")
        self.lease_copy.set_visible(bool(lease_id))
        if not lease_id:
            self.lease_row.set_subtitle(ANY_LEASE)
        elif lease is None:
            self.lease_row.set_subtitle(lease_id)
        else:
            self.lease_row.set_subtitle(lease_line(lease))

    def _show_where(self) -> None:
        only = [
            *self._only_countries,
            *(f"{len(self._only_nodes)} relays",) * bool(self._only_nodes),
        ]
        bits = []
        if only:
            bits.append("only " + ", ".join(only))
        if self._never_countries:
            bits.append("never " + ", ".join(self._never_countries))
        self.where_row.set_subtitle(" · ".join(bits) or "Tor's choice")

    def _on_choose_where(self, *_args) -> None:
        from .tor import TorExitsDialog

        def use(only, nodes, never) -> None:
            self._only_countries, self._only_nodes, self._never_countries = only, nodes, never
            self._show_where()

        TorExitsDialog(
            self._only_countries, self._only_nodes, self._never_countries, use, module=self.module
        ).present(self)

    def _copy_lease(self, *_args) -> None:
        if self._lease:
            Gdk.Display.get_default().get_clipboard().set(self._lease)
            self._say(f"Copied {self._lease}", error=False)

    def _on_choose_lease(self, *_args) -> None:
        if self.module:
            tell = lambda m: self._say(m, error=False)  # noqa: E731 - the picker's copy confirm
            picker = LeasePicker(self.module, self.country, self._lease, self._set_lease, tell)
            picker.present(self)

    def _on_choose_config(self, *_args) -> None:
        dialog = Gtk.FileDialog(title="The VPN's config", modal=True)

        def chosen(d, result) -> None:
            try:
                f = d.open_finish(result)
            except GLib.Error:
                return  # dismissed
            self.use_config(f.get_path())

        dialog.open(self.get_root(), None, chosen)

    def use_config(self, path: str) -> None:
        """Read a chosen config and let the module say what it is."""
        try:
            with open(path, encoding="utf-8") as f:  # noqa: PTH123
                text = f.read()
        except (OSError, UnicodeDecodeError) as exc:
            self._config_text = None
            self.config_row.set_subtitle(str(exc))
            return
        self.use_config_text(text, os.path.splitext(os.path.basename(path))[0])

    def use_config_text(self, text: str, name: str) -> None:
        needs = getattr(providers.get_provider(self.module), "needs_login", None)
        login = callable(needs) and needs(text)
        self.login_user_row.set_visible(login)
        self.login_password_row.set_visible(login)
        if login:
            # Checked once the login is there (collect): it goes inline.
            self._config_raw, self._config_text = text, None
            self.config_row.set_subtitle(LOGIN_HINT)
        else:
            self._config_raw = None
            try:
                summary = providers.check_config(self.module, text)
            except providers.ProviderError as exc:
                self._config_text = None
                self.config_row.set_subtitle(str(exc))
                return
            self._config_text = text
            self.config_row.set_subtitle(summary)
        if not self.name_row.get_text().strip():  # named after a config it takes
            self.name_row.set_text(re.sub(r"[/\s]+", "-", name).strip("-") or name)

    def _on_import(self, *_args) -> None:
        SourcePicker(self.module, self._imported).present(self)

    def _imported(self, text: str, label: str) -> None:
        self.use_config_text(text, label)

    def _refresh(self, *_args) -> None:
        if hasattr(self, "service_rows"):
            in_gateway = RESOLVE_MODES[self.resolve_row.get_selected()][0] == "resolver"
            for row in self.service_rows.values():
                row.set_visible(in_gateway)
        exposed = self.expose_row.get_active()
        for row in (self.bind_row, self.port_row, self.auth_row):
            row.set_visible(exposed)
        authed = exposed and self.auth_row.get_active()
        self.user_row.set_visible(authed)
        self.password_row.set_visible(authed)
        bind = self.bind_row.get_text().strip() or "127.0.0.1"
        loopback = bind in ("127.0.0.1", "::1", "localhost") or bind.startswith("127.")
        self.open_row.set_visible(exposed and not authed and not loopback)
        # RFC 1929: the user and password cross the network as they are.
        self.auth_row.set_subtitle("" if loopback else "sent unencrypted: use a VPN or SSH tunnel")
        self.test_row.set_visible(self.module is None)

    def _say(self, text: str, *, error: bool = True) -> None:
        self.status_label.set_text(text)
        self.status_label.set_visible(bool(text))
        (self.status_label.add_css_class if error else self.status_label.remove_css_class)("error")

    def collect(self) -> dict:
        """The form as the arguments of an exit, or ValueError saying what is wrong.
        Kept free of side effects so it can be tested without a display server."""
        name = self.name_row.get_text().strip()
        if not exits.valid_name(name):
            raise ValueError("give the exit a name (no slash, not starting with -)")
        password = None
        module = self.module
        if module:
            country = self.country.lower() if self.country else None
            if selection.supports(module):
                ep = exits.module_endpoint(module, lease=None, country=None)
                ep.only_countries = list(self._only_countries)
                ep.only_nodes = list(self._only_nodes)
                ep.never_countries = list(self._never_countries)
                sel = selection.of(ep)
                if sel and (problems := sel.problems()):
                    raise ValueError("; ".join(problems))
            else:
                ep = exits.module_endpoint(module, lease=self._lease, country=country)
                ep.options = providers.clean_options(
                    module, {k: r.get_text() for k, r in self._option_rows.items()}
                )
        elif self.direct:
            ep, _none = endpoint.parse("direct")
        else:
            text = self.endpoint_row.get_text().strip()
            if (
                self.ex is not None
                and not self.ex.endpoint.module
                and text == endpoint_text(self.ex.endpoint)
            ):
                ep = self.ex.endpoint  # unchanged: keep it, and its stored password
            else:
                try:
                    ep, password = endpoint.parse(text)
                except endpoint.EndpointError as exc:
                    raise ValueError(str(exc)) from exc
        expose, expose_password = None, None
        if self.expose_row.get_active():
            user = self.user_row.get_text().strip() if self.auth_row.get_active() else None
            expose_password = self.password_row.get_text() if user else None
            kept = (
                self.ex is not None
                and self.ex.expose is not None
                and self.ex.expose.username == user
                and self.ex.expose.has_password
            )
            expose = exits.make_expose(
                self.bind_row.get_text().strip() or "127.0.0.1",
                int(self.port_row.get_value()),
                username=user,
                password=expose_password or ("kept" if user and kept else None),
                allow_open=self.open_row.get_active(),
            )
            for other in exits.list_exits():
                if (
                    other.expose
                    and other.expose.port == expose.port
                    and (not self.ex or other.id != self.ex.id)
                ):
                    raise ValueError(f"port {expose.port} is already {other.name}'s")
        mode = RESOLVE_MODES[self.resolve_row.get_selected()][0]
        services = [n for n, row in self.service_rows.items() if row.get_active()]
        if mode == "resolver" and not services:
            raise ValueError("choose at least one DNS service")
        config = None
        if module and providers.takes_config(module):
            kept = self.ex is not None and self.ex.endpoint.module == module
            if self._config_raw is not None:
                user = self.login_user_row.get_text().strip()
                password = self.login_password_row.get_text()
                if not user or not password:
                    raise ValueError("give the VPN's username and password")
                prov = providers.get_provider(module)
                self._config_text = prov.with_login(self._config_raw, user, password)
                providers.check_config(module, self._config_text)
            if self._config_text is None and not kept:
                raise ValueError("choose the VPN's config file")
            if mode != "resolver":
                raise ValueError("a VPN exit resolves names in its gateway: choose a resolver")
            config = self._config_text
        services = services or prefs.new_exit_dns().services
        dns_cfg = DnsConfig(
            mode=mode,
            upstream=services[0],
            upstreams=services,
            blocklists=[n for n, row in self.list_rows.items() if row.get_active()],
        )
        return {
            "name": name,
            "endpoint": ep,
            "password": password,
            "expose": expose,
            "expose_password": expose_password or None,
            "dns": dns_cfg,
            "socks_auth": SOCKS_AUTH[self.socks_row.get_selected()][0],
            "config": config,
        }

    def _on_test(self, *_args) -> None:
        """Probe a plain endpoint from here, the way kiwi-fox probes before it
        creates a profile. A module's exit only exists once it is up."""
        text = self.endpoint_row.get_text().strip()
        try:
            ep, password = endpoint.parse(text)
        except endpoint.EndpointError as exc:
            self.test_row.set_subtitle(str(exc))
            return
        if password is None and self.ex is not None and text == endpoint_text(self.ex.endpoint):
            password = secrets.lookup(self.ex.id)
        self.test_button.set_sensitive(False)
        self.test_row.set_subtitle("asking…")

        def done(info) -> None:
            self.test_button.set_sensitive(True)
            where = " ".join(x for x in (info.country, info.city, info.asn) if x)
            self.test_row.set_subtitle(f"{info.ip} {where}".rstrip())

        def failed(exc: Exception) -> None:
            self.test_button.set_sensitive(True)
            self.test_row.set_subtitle(f"no answer: {exc}")

        worker.run(lambda: endpoint.preflight(ep, password), done, failed)

    def _on_save(self, *_args) -> None:
        try:
            form = self.collect()
        except (ValueError, providers.ProviderError) as exc:
            self._say(str(exc))
            return
        self._say("")
        ex = self.ex

        def work():
            if ex is None:
                created = exits.create(
                    form["name"],
                    form["endpoint"],
                    password=form["password"],
                    dns=form["dns"],
                    expose=form["expose"],
                    expose_password=form["expose_password"],
                )
                if created.socks_auth != form["socks_auth"]:
                    created.socks_auth = form["socks_auth"]
                    exits.save(created)
                if form["config"] is not None:
                    exits.set_config(created, form["config"])
                return created
            if form["name"] != ex.name and exits.find_by_name(form["name"]):
                raise exits.ExitError(f"an exit named {form['name']!r} already exists")
            # Checked (collect), then written together with its passwords, or
            # nothing: exits.commit puts everything back if a step fails.
            changes: dict[str, str | None] = {}
            if form["endpoint"] is not ex.endpoint:
                changes["endpoint"] = form["password"] or None
            if form["expose"] is None or not form["expose"].username:
                changes["expose"] = None
            elif form["expose_password"]:
                changes["expose"] = form["expose_password"]
            new = ex.model_copy(deep=True)
            new.name, new.endpoint, new.dns = form["name"], form["endpoint"], form["dns"]
            new.expose, new.socks_auth = form["expose"], form["socks_auth"]
            exits.commit(new, changes)
            exits.clear_pending_expose(new.id)
            if form["config"] is not None:
                exits.set_config(new, form["config"])
            return new

        def done(saved) -> None:
            self.close()
            self._on_saved(saved)

        worker.run(work, done, lambda exc: self._say(str(exc)))


class SourcePicker(Adw.Dialog):
    """The configs a module finds on this computer (vpn: NetworkManager's
    connections); choosing one hands its text back."""

    def __init__(self, module: str, on_pick) -> None:
        super().__init__(title="Import", content_width=420, content_height=420)
        self.module, self._on_pick = module, on_pick
        page = Adw.PreferencesPage()
        self.group = Adw.PreferencesGroup(description="Found on this computer, and free VPNs")
        self.status = Adw.ActionRow(title="looking…", use_markup=False)
        self.group.add(self.status)
        page.add(self.group)
        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        view.set_content(page)
        self.set_child(view)

        def look():
            found = providers.config_sources(module)
            return [(src, providers.source_help(module, src.id)) for src in found]

        worker.run(look, self._show, self._failed)

    def _show(self, found) -> None:
        if not found:
            self.status.set_title("none found")
            return
        self.group.remove(self.status)
        for src, why in found:
            row = Adw.ActionRow(title=src.label, subtitle=src.detail or "", use_markup=False)
            row.set_activatable(True)
            row.connect("activated", self._on_row, src)
            if why:
                explain(row, why, app="providers", anchor="free-vpn")
            self.group.add(row)

    def _failed(self, exc: Exception) -> None:
        self.status.set_title(str(exc))

    def _on_row(self, row, src) -> None:
        row.set_subtitle("reading…")

        def done(text: str) -> None:
            self.close()
            self._on_pick(text, src.label)

        def failed(exc: Exception) -> None:
            row.set_subtitle(str(exc))

        worker.run(lambda: providers.config_from(self.module, src.id), done, failed)


class ExitDetails(Adw.Dialog):
    """Everything about one exit, and who is inside its gateway right now."""

    def __init__(self, ex, on_changed=None, toast=None) -> None:
        super().__init__(title=ex.name, content_width=560, content_height=640)
        self.ex = ex
        self._on_changed = on_changed
        self._toast = toast
        name = paths.gateway_name(ex.id)

        page = Adw.PreferencesPage()
        state = Adw.PreferencesGroup(title="Gateway")
        self.state_row = _row("State", "checking…")
        state.add(self.state_row)
        state.add(_row("Container", name, copy=name, toast=toast))
        state.add(
            _row(
                "Join it with", f"--network container:{name}", copy=f"container:{name}", toast=toast
            )
        )
        self.members_row = _row("Members", "—")
        state.add(self.members_row)
        logs_row = Adw.ActionRow(
            title="Container logs",
            subtitle="the provider's and the gateway's",
            use_markup=False,
        )
        logs_row.set_subtitle_lines(0)
        show = Gtk.Button(label="View logs", valign=Gtk.Align.CENTER)
        show.connect("clicked", lambda *_: LogsDialog(self.ex, self._toast).present(self))
        logs_row.add_suffix(show)
        state.add(logs_row)
        page.add(state)

        up = Adw.PreferencesGroup(title="Upstream")
        up.add(
            _row(
                "Endpoint",
                ex.endpoint.label
                + (f" (user {ex.endpoint.username})" if ex.endpoint.username else ""),
            )
        )
        if ex.endpoint.module:
            up.add(
                _row(
                    "Provider",
                    provider_line(ex, _noun_of(ex.endpoint.module)),
                    copy=ex.endpoint.lease,
                    toast=toast,
                )
            )
            # What the module says about the running tunnel (a VPN's MTU fitted
            # to the path): filled in with the state, shown only when there is one.
            self.note_row = _row("Tunnel", "")
            self.note_row.set_visible(False)
            up.add(self.note_row)
        if ex.last_exit:
            e = ex.last_exit
            self.seen_row = _row(
                "Last seen exit",
                f"{e.ip} · {e.country or '?'} {e.city or ''} · {e.seen:%Y-%m-%d %H:%M}",
            )
            up.add(self.seen_row)
        if gateway.renews(ex):
            # A module that sells IPs (9proxy): a new one only when asked, and the
            # asking says what it costs.
            self.renew_row = Adw.ActionRow(title="New IP", subtitle=RENEW_HINT, use_markup=False)
            self.renew_row.set_subtitle_lines(0)
            self.renew_button = Gtk.Button(label="New IP…", valign=Gtk.Align.CENTER)
            self.renew_button.connect("clicked", self._on_renew)
            self.renew_row.add_suffix(self.renew_button)
            up.add(self.renew_row)
            # An option the module can change on a running exit (9proxy: back to
            # an IP from today's list, at no cost): picked here, applied at once.
            for opt in providers.exit_options(ex.endpoint.module):
                if opt.key in self._live_options():
                    row = Adw.ActionRow(
                        title=opt.title,
                        subtitle=ex.endpoint.options.get(opt.key) or "not chosen",
                        use_markup=False,
                    )
                    choose = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
                    choose.connect("clicked", self._on_live_option, opt, row)
                    row.add_suffix(choose)
                    up.add(row)
        if providers.has_accounts(ex.endpoint.module):
            noun = providers.account_noun(ex.endpoint.module)
            try:
                label = providers.account_label(ex.endpoint.module, ex.endpoint.options)
            except providers.ProviderError as exc:
                label = str(exc)
            up.add(_row(noun[:1].upper() + noun[1:], label))
        up.add(_row("Mode", gateway.MODES[gateway.mode(ex)]))
        if held := exits.pending_expose(ex.id):
            up.add(_row("Host port", f"{held[0].address} waits for your yes (Edit…)"))
        if gateway.image_pending(paths.gateway_name(ex.id)):
            up.add(_row("Gateway image", "a newer one waits; used when the exit next starts"))
        up.add(_row("Resolve through", _resolve_label(ex.dns)))
        lists = ", ".join(BLOCKLIST_LABELS.get(n, (n,))[0].lower() for n in ex.dns.blocklists)
        up.add(_row("Ad-blocking", lists or "off"))
        up.add(_row("Client credentials", dict(SOCKS_AUTH)[ex.socks_auth]))
        page.add(up)

        if ex.expose:
            host = Adw.PreferencesGroup(title="On this computer")
            url = proxy_url(ex)
            host.add(_row("Proxy", url, copy=url, toast=toast))
            host.add(_row("Password", "required" if ex.expose.username else "none"))
            page.add(host)

        about = Adw.PreferencesGroup(title="Exit")
        about.add(_row("Id", ex.id, copy=ex.id, toast=toast))
        if ex.owner:
            about.add(_row("Made by", ex.owner))
        if ex.notes:
            about.add(_row("Notes", ex.notes))
        page.add(about)

        header = Adw.HeaderBar()
        edit = Gtk.Button(label="Edit…")
        edit.connect("clicked", self._on_edit)
        header.pack_start(edit)
        view = Adw.ToolbarView()
        view.add_top_bar(header)
        view.set_content(page)
        self.set_child(view)
        self._load_state(name)

    def _on_renew(self, *_args) -> None:
        dialog = Adw.AlertDialog(
            heading="A new IP?",
            body=f"This uses one IP from your {self.ex.endpoint.module} balance.",
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("renew", "New IP")
        dialog.set_response_appearance("renew", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("cancel")
        dialog.connect("response", self._on_renew_answer)
        dialog.present(self)

    def _live_options(self) -> tuple[str, ...]:
        try:
            return tuple(
                getattr(providers.get_provider(self.ex.endpoint.module), "live_options", ())
            )
        except providers.ProviderError:
            return ()

    def _on_live_option(self, _button, opt, row) -> None:
        def picked(value, lease) -> None:
            if not value:
                return
            self.ex.endpoint.options[opt.key] = value
            exits.save(self.ex)
            row.set_subtitle("changing…")

            def done(result) -> None:
                lines, info = result
                row.set_subtitle(lease.label if lease and lease.label else value)
                self.renew_row.set_subtitle(" · ".join(lines[:2]) or "done")
                if self._on_changed:
                    self._on_changed(self.ex)

            worker.run(lambda: gateway.renew(self.ex), done, lambda exc: row.set_subtitle(str(exc)))

        LeasePicker(
            self.ex.endpoint.module,
            self.ex.endpoint.country,
            self.ex.endpoint.options.get(opt.key),
            picked,
            choices=(opt.key, opt.title),
        ).present(self)

    def _on_renew_answer(self, _dialog, response: str) -> None:
        if response != "renew":
            return
        self.renew_button.set_sensitive(False)
        self.renew_row.set_subtitle("asking…")
        # A new IP, not the one picked from a list before.
        if any(self.ex.endpoint.options.pop(key, None) for key in self._live_options()):
            exits.save(self.ex)

        def done(result) -> None:
            lines, info = result
            self.renew_button.set_sensitive(True)
            self.renew_row.set_subtitle(" · ".join(lines[:2]) or "done")
            if info is not None and self._on_changed:
                self._on_changed(self.ex)

        def failed(exc: Exception) -> None:
            self.renew_button.set_sensitive(True)
            self.renew_row.set_subtitle(str(exc))

        worker.run(lambda: gateway.renew(self.ex), done, failed)

    def _load_state(self, name: str) -> None:
        def work():
            if not podman.available():
                return False, [], None, None
            running = podman.is_running(name)
            if not running:
                return False, [], None, None
            members = podman.dependents(name)
            note = gateway.provider_note(self.ex)
            return True, members, note, gateway.tunnel_passes(self.ex, max_age=0)

        def done(result) -> None:
            running, members, note, passes = result
            held = " · kept up until taken down" if gateway.held(self.ex.id) else ""
            silent = " · VPN not answering" if passes is False else ""
            self.state_row.set_subtitle(("up" if running else "down") + silent + held)
            if passes is False:
                explain(self.state_row, gateway.TUNNEL_SILENT_HINT, app="providers", anchor="vpn")
            self.members_row.set_subtitle(", ".join(members) or "none")
            if note and hasattr(self, "note_row"):
                self.note_row.set_subtitle(note[0])
                if note[1]:
                    explain(self.note_row, note[1], app="providers", anchor="vpn")
                self.note_row.set_visible(True)

        worker.run(work, done)

    def _on_edit(self, *_args) -> None:
        def saved(ex) -> None:
            self.close()
            if self._on_changed:
                self._on_changed(ex)

        ExitEditor(self.ex, saved).present(self)


def lease_line(lease: Lease) -> str:
    """One line for a lease: the full id (to be read and copied), place, kind and
    what the module adds."""
    place = lease.city or lease.country
    return " · ".join(x for x in (lease.id, place, lease.kind, lease.detail, lease.isp) if x)


def _noun_of(module: str | None) -> str:
    """What the module calls one of its leases ("node" for Mysterium); "exit" when
    it does not say or cannot be loaded."""
    if not module:
        return "exit"
    try:
        return providers.lease_noun_of(providers.load(module)[0])
    except Exception:  # noqa: BLE001 - wording only
        return "exit"


def provider_line(ex, noun: str) -> str:
    """The details row for a module exit: module, the chosen lease by the module's
    name for it, the country."""
    if ex.endpoint.lease == ex.id:  # a VPN exit: its own tunnel, nothing to choose
        return f"{ex.endpoint.module} · its own tunnel"
    chosen = ex.endpoint.lease or "the module's choice"
    country = ex.endpoint.country.upper() if ex.endpoint.country else "any"
    return f"{ex.endpoint.module} · {noun} {chosen} · country {country}"


class LeasePicker(Adw.Dialog):
    """Choose a module's exit — a Mysterium provider, a gluetun server — the way
    Mysterium's own app does: every one the module offers for the country, best
    first, with a search box (any part of an id, a city, an ISP), one toggle per
    IP type, and a field to force an id the list does not show. `on_picked(id,
    lease)` gets the choice; None for the module's own."""

    def __init__(
        self,
        module: str,
        country: str | None,
        current: str | None,
        on_picked,
        toast=None,
        choices=None,
    ) -> None:
        self.module, self.country, self.current = module, country, current
        self._on_picked = on_picked
        self._toast = toast
        # An exit option's own list (9proxy: today's IPs) instead of the leases.
        self._choices = choices  # (key, noun) or None
        self._leases: list[Lease] = []
        self._kind: str | None = None
        self._mirroring = False
        self.noun = "exit"
        self.rows: list[Adw.ActionRow] = []
        where = f" in {country.upper()}" if country else ""
        super().__init__(
            title=f"{choices[1]}{where}" if choices else f"Exit through {module}{where}",
            content_width=720,
            content_height=780,
        )
        header, cancel, self.use_button = _dialog_header("Use", self._on_use)
        cancel.connect("clicked", lambda *_: self.close())
        copy = Gtk.Button(
            icon_name="edit-copy-symbolic",
            valign=Gtk.Align.CENTER,
            tooltip_text="Copy the selected id",
        )
        copy.add_css_class("flat")
        copy.connect("clicked", self._copy_selected)
        header.pack_start(copy)

        box = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=8,
            margin_top=12,
            margin_bottom=12,
            margin_start=12,
            margin_end=12,
        )
        self.search = Gtk.SearchEntry(placeholder_text="any part of an id, a city, an ISP…")
        self.search.connect("search-changed", lambda *_: self.listbox.invalidate_filter())
        box.append(self.search)
        self.kinds = Gtk.Box(spacing=6)
        box.append(self.kinds)
        self.status = Gtk.Label(label="asking the module…", xalign=0, wrap=True)
        self.status.add_css_class("dim-label")
        box.append(self.status)

        self.listbox = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.listbox.add_css_class("boxed-list")
        self.listbox.set_filter_func(self._filter)
        self.listbox.connect("row-activated", lambda _lb, row: self._pick(row.lease_id))
        self.listbox.connect("row-selected", self._on_selected)
        any_row = Adw.ActionRow(use_markup=False)
        any_row.set_title(ANY_LEASE)
        any_row.set_subtitle("the module picks")
        any_row.lease_id, any_row.lease = None, None
        self.listbox.append(any_row)
        if current is None:
            self.listbox.select_row(any_row)
        box.append(Gtk.ScrolledWindow(vexpand=True, child=self.listbox))

        force = Adw.PreferencesGroup()
        # The chosen id, in full: a clicked row lands here (to read and copy), and
        # one typed here forces an id the list does not show.
        self.id_row = Adw.EntryRow(title=self._id_title())
        if current:
            self.id_row.set_text(current)
        self.id_row.connect("changed", self._on_typed)
        copy_id = Gtk.Button(
            icon_name="edit-copy-symbolic", valign=Gtk.Align.CENTER, tooltip_text="Copy this id"
        )
        copy_id.add_css_class("flat")
        copy_id.connect("clicked", self._copy_selected)
        self.id_row.add_suffix(copy_id)
        use_id = Gtk.Button(label="Use this id", valign=Gtk.Align.CENTER)
        use_id.connect("clicked", lambda *_: self._pick(self.id_row.get_text().strip()))
        self.id_row.add_suffix(use_id)
        force.add(self.id_row)
        box.append(force)

        view = Adw.ToolbarView()
        view.add_top_bar(header)
        view.set_content(box)
        self.set_child(view)
        self._load()

    # ------------------------------------------------------------------ data
    def _load(self) -> None:
        module, country = self.module, self.country

        def work():
            prov, manifest = providers.load(module)
            ctx = providers.context_for(module, manifest)
            if self._choices:
                key, noun = self._choices
                return manifest, noun, list(prov.option_choices(ctx, key, country))
            return manifest, providers.lease_noun_of(prov), providers.leases_for(prov, ctx, country)

        def done(result) -> None:
            manifest, noun, leases = result
            self.noun = noun
            self._leases = sorted(leases, key=lambda x: -(x.quality or 0))
            for lease in self._leases:
                row = self._row_for(lease)
                self.rows.append(row)
                self.listbox.append(row)
                if lease.id == self.current:
                    self.listbox.select_row(row)  # its full id lands in the id row
            self._build_kinds()
            n = len(self._leases)
            where = f" in {country.upper()}" if country else ""
            self.set_title(f"{manifest.title} {noun}{where}")
            self.id_row.set_title(self._id_title())
            self.status.set_text(
                f"{n} {providers.plural(noun, n)} to choose from{where}, best first — "
                "click one to see its full id"
                if n
                else f"{manifest.title} offers nothing to choose{where}; "
                f"the module's choice, or a {noun} id typed below"
            )

        def failed(exc: Exception) -> None:
            self.status.set_text(f"module: {exc} — an id can still be typed below")

        worker.run(work, done, failed)

    def _id_title(self) -> str:
        example = self._leases[0].short_id if self._leases else "0x…"
        return (
            f"{self.noun.capitalize()} id, {example} for example — "
            "the selected one, or type one to force it"
        )

    def _on_selected(self, _lb, row) -> None:
        """A clicked row shows its full id in the id row, where it can be read and
        copied. Deselecting leaves whatever is typed there."""
        if row is None:
            return
        self._mirroring = True
        try:
            self.id_row.set_text(getattr(row, "lease_id", None) or "")
        finally:
            self._mirroring = False

    def _on_typed(self, *_args) -> None:
        """Typing an id of one's own un-selects the list: the typed one is meant."""
        if self._mirroring:
            return
        row = self.listbox.get_selected_row()
        if (
            row is not None
            and (getattr(row, "lease_id", None) or "") != self.id_row.get_text().strip()
        ):
            self.listbox.unselect_all()

    def _row_for(self, lease: Lease) -> Adw.ActionRow:
        place = lease.city or lease.country or ""
        # Plain text, set after use_markup is off (construction order is not
        # guaranteed): ISPs are "1&1", "GmbH & Co. KG".
        row = Adw.ActionRow(use_markup=False, tooltip_text=lease.id)
        row.set_title(f"{lease.short_id}   {place}".rstrip())
        row.set_subtitle(" · ".join(x for x in (lease.kind, lease.detail, lease.isp) if x))
        row.set_subtitle_lines(0)
        row.lease_id, row.lease = lease.id, lease
        return row

    def _build_kinds(self) -> None:
        counts: dict[str, int] = {}
        for lease in self._leases:
            if lease.kind:
                counts[lease.kind] = counts.get(lease.kind, 0) + 1
        if not counts:
            return
        first = Gtk.ToggleButton(label=f"All ({len(self._leases)})", active=True)
        first.connect("toggled", self._on_kind, None)
        self.kinds.append(first)
        for kind, n in sorted(counts.items(), key=lambda kv: -kv[1]):
            button = Gtk.ToggleButton(label=f"{kind} ({n})", group=first)
            button.connect("toggled", self._on_kind, kind)
            self.kinds.append(button)

    # ---------------------------------------------------------------- filter
    def _on_kind(self, button, kind: str | None) -> None:
        if button.get_active():
            self._kind = kind
            self.listbox.invalidate_filter()

    def _filter(self, row) -> bool:
        lease = getattr(row, "lease", None)
        if lease is None:
            return True  # the module's own choice is always there
        return (self._kind is None or lease.kind == self._kind) and lease.matches(
            self.search.get_text()
        )

    # ---------------------------------------------------------------- choice
    def _resolve_typed(self, text: str) -> str:
        """A typed id — the full one, the short form (0xcbb6…eb78), a prefix, or any
        unique piece — becomes the full id when exactly one loaded provider matches;
        otherwise it is used as typed (an id the list does not carry)."""
        text = text.strip()
        if not text:
            return text
        for lease in self._leases:
            if text in (lease.id, lease.short_id):
                return lease.id
        hits = [x for x in self._leases if text.lower() in x.id.lower()]
        return hits[0].id if len(hits) == 1 else text

    def _copy_selected(self, *_args) -> None:
        row = self.listbox.get_selected_row()
        text = (getattr(row, "lease_id", None) if row else None) or self.id_row.get_text().strip()
        if text:
            Gdk.Display.get_default().get_clipboard().set(text)
            if self._toast:
                self._toast(f"Copied {text}")

    def _on_use(self, *_args) -> None:
        forced = self.id_row.get_text().strip()
        row = self.listbox.get_selected_row()
        if forced and (row is None or row.lease_id is None):
            self._pick(self._resolve_typed(forced))
        elif row is not None:
            self._pick(row.lease_id)

    def _pick(self, lease_id: str | None) -> None:
        lease = next((x for x in self._leases if x.id == lease_id), None)
        self._on_picked(lease_id or None, lease)
        if self.get_mapped():
            self.close()


class ModuleConfigDialog(Adw.Dialog):
    """What a module needs from the user — the settings it declares — as a form: a
    file is chosen, a password is typed unechoed, text is typed. Apply hands the
    values to the module's ``configure`` and shows what it says."""

    def __init__(
        self,
        name: str,
        on_done=None,
        *,
        title: str | None = None,
        settings: list | None = None,
        apply=None,
        primary: str = "Apply",
        description: str | None = None,
    ) -> None:
        """The module's own settings and ``configure`` by default; another form
        (a new Mysterium wallet) with ``settings`` and ``apply(values) -> lines``."""
        self.name = name
        self.prov, self.manifest = providers.load(name)
        self.ctx = providers.context_for(name, self.manifest)
        super().__init__(
            title=title or f"Configure {self.manifest.title}",
            content_width=560,
            content_height=460,
        )
        self._on_done = on_done
        self._settings = list(settings) if settings is not None else self.prov.settings(self.ctx)
        self._apply = apply or (lambda values: self.prov.configure(self.ctx, values))
        self._files: dict[str, str] = {}
        self.rows: dict[str, Gtk.Widget] = {}
        page = Adw.PreferencesPage()
        group = Adw.PreferencesGroup(
            description=description or self.manifest.notes or self.manifest.description
        )
        for st in self._settings:
            title = st.title + ("" if st.required else " (optional)")
            if st.kind == "file":
                row = Adw.ActionRow(title=title, subtitle=st.help or "no file chosen")
                row.set_subtitle_lines(0)
                choose = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
                choose.connect("clicked", self._on_choose, st.key, row)
                row.add_suffix(choose)
            elif st.kind == "password":
                row = Adw.PasswordEntryRow(title=title)
            else:
                row = Adw.EntryRow(title=title)
            group.add(row)
            if st.kind != "file" and st.help:
                note = Adw.ActionRow(subtitle=st.help, use_markup=False)
                note.set_subtitle_lines(0)
                group.add(note)
            self.rows[st.key] = row
        page.add(group)

        if settings is None:
            self.state_row = _row("Now", self.prov.configured(self.ctx) or "not configured")
            state = Adw.PreferencesGroup()
            state.add(self.state_row)
            page.add(state)
        status = Adw.PreferencesGroup()
        self.status_label = Gtk.Label(wrap=True, xalign=0, visible=False)
        self.status_label.add_css_class("dim-label")
        status.add(self.status_label)
        page.add(status)

        header, cancel, self.apply_button = _dialog_header(primary, self._on_apply)
        cancel.connect("clicked", lambda *_: self.close())
        view = Adw.ToolbarView()
        view.add_top_bar(header)
        view.set_content(page)
        self.set_child(view)

    def _on_choose(self, _button, key: str, row: Adw.ActionRow) -> None:
        dialog = Gtk.FileDialog(title=row.get_title())

        def picked(d, result) -> None:
            try:
                file = d.open_finish(result)
            except GLib.Error:
                return  # cancelled
            if file is not None and file.get_path():
                self._files[key] = file.get_path()
                row.set_subtitle(file.get_path())

        dialog.open(self.get_root(), None, picked)

    def collect(self) -> dict[str, str]:
        """The values as typed and chosen, or ValueError naming what is missing.
        Side-effect free, so it can be tested without a display server."""
        values: dict[str, str] = {}
        for st in self._settings:
            if st.kind == "file":
                value = self._files.get(st.key, "")
            else:
                value = self.rows[st.key].get_text()
            if st.required and not value:
                raise ValueError(f"{st.title} is needed")
            values[st.key] = value
        return values

    def _say(self, text: str) -> None:
        self.status_label.set_text(text)
        self.status_label.set_visible(bool(text))

    def _on_apply(self, *_args) -> None:
        try:
            values = self.collect()
        except ValueError as exc:
            self._say(str(exc))
            return
        self.apply_button.set_sensitive(False)
        self._say("Applying…")

        def done(lines: list[str]) -> None:
            self.close()
            if self._on_done:
                self._on_done(lines)

        def failed(exc: Exception) -> None:
            self.apply_button.set_sensitive(True)
            self._say(str(exc))

        worker.run(lambda: self._apply(values), done, failed)


class ModulesGroup(Adw.PreferencesGroup):
    """The installed provider modules, one row each: is the image there, is it
    running, Set up, and Configure… or Wallets… — on Preferences → Modules and in
    the Provider modules dialog alike."""

    def __init__(self, toast=None, on_configured=None) -> None:
        super().__init__(title="Provider modules", description="Upstreams that become SOCKS5 exits")
        self._toast = toast
        self._on_configured = on_configured  # (module name) -> None, e.g. a snapshot
        self._setup_buttons: list[Gtk.Button] = []  # disabled together: one build at a time
        explain(
            self,
            "Each module turns an upstream (Tor, a VPN, 9proxy, Mysterium) into plain "
            "SOCKS5 for an exit. Install more with kiwi: kiwi install kiwi-plugin-tor "
            "(or -vpn, -9proxy, -myst).",
            app="providers",
        )
        names = providers.discover()
        if not names:
            self.add(_row("No modules installed", "kiwi install kiwi-plugin-tor"))
        for name in names:
            self.add(self._module_row(name))

    def _module_row(self, name: str) -> Adw.ActionRow:
        try:
            _prov, manifest = providers.load(name)
            title = manifest.title + (" · account required" if manifest.needs_account else "")
        except providers.ProviderError as exc:
            return _row(name, f"broken: {exc}")
        row = Adw.ActionRow(title=title, subtitle="checking…", use_markup=False)
        row.set_subtitle_lines(0)
        try:
            prov, manifest = providers.load(name)
            has_settings = bool(prov.settings(providers.context_for(name, manifest)))
        except providers.ProviderError:
            has_settings = False
        if providers.has_accounts(name):
            noun = providers.account_noun(name)
            from .accounts import plural_title

            accounts = Gtk.Button(label=f"{plural_title(noun)}…", valign=Gtk.Align.CENTER)
            accounts.connect("clicked", self._on_accounts, name, row)
            row.add_suffix(accounts)
        elif has_settings:
            configure = Gtk.Button(label="Configure…", valign=Gtk.Align.CENTER)
            configure.connect("clicked", self._on_configure, name, row)
            row.add_suffix(configure)
        button = Gtk.Button(label="Set up", valign=Gtk.Align.CENTER)
        button.connect("clicked", self._on_setup, name, row)
        row.add_suffix(button)
        self._setup_buttons.append(button)
        self._status(name, row)
        return row

    def _status(self, name: str, row: Adw.ActionRow) -> None:
        def work():
            prov, manifest = providers.load(name)
            ctx = providers.context_for(name, manifest)
            if not podman.available():
                return "podman is not installed"
            status = prov.status(ctx)
            image = "image ready" if status.image_present else "image missing — set it up"
            bits = [name, image, "running" if status.running else "idle"]
            if prov.settings(ctx):
                bits.append(prov.configured(ctx) or "not configured")
            return " · ".join(bits)

        def done(text: str) -> None:
            row.set_subtitle(text)
            found = re.search(r"0x[0-9a-fA-F]{40}", text)  # a Mysterium identity
            if found and getattr(row, "copy_button", None) is None:
                identity = found.group(0)
                button = Gtk.Button(
                    icon_name="edit-copy-symbolic",
                    valign=Gtk.Align.CENTER,
                    tooltip_text="Copy the identity",
                )
                button.add_css_class("flat")

                def on_copy(*_a) -> None:
                    Gdk.Display.get_default().get_clipboard().set(identity)
                    if self._toast:
                        self._toast(f"Copied {identity}")

                button.connect("clicked", on_copy)
                row.add_suffix(button)
                row.copy_button = button

        worker.run(work, done, lambda exc: row.set_subtitle(f"{name} · {exc}"))

    def _on_configure(self, _button, name: str, row: Adw.ActionRow) -> None:
        def done(lines: list[str]) -> None:
            self._status(name, row)
            if self._toast:
                self._toast(lines[0] if lines else f"{name} configured")
            if self._on_configured:
                self._on_configured(name)

        ModuleConfigDialog(name, done).present(self)

    def _on_accounts(self, _button, name: str, row: Adw.ActionRow) -> None:
        def changed(_name: str) -> None:
            self._status(name, row)
            if self._on_configured:
                self._on_configured(name)

        from .accounts import AccountsDialog

        AccountsDialog(name, toast=self._toast, on_changed=changed).present(self)

    def _on_setup(self, _button: Gtk.Button, name: str, row: Adw.ActionRow) -> None:
        from .. import setup

        # One at a time: two image builds at once make podman serialise and look
        # hung, so every Set up is disabled until this one finishes.
        for b in self._setup_buttons:
            b.set_sensitive(False)
        row.set_subtitle("building or pulling its image…")

        def reenable() -> None:
            for b in self._setup_buttons:
                b.set_sensitive(True)

        def done(_r) -> None:
            reenable()
            self._status(name, row)
            if self._toast:
                self._toast(self._setup_note(name))

        def failed(exc: Exception) -> None:
            reenable()
            row.set_subtitle(f"{name} · setup failed: {exc}")

        worker.run(lambda: setup.setup_module(name), done, failed)

    def _setup_note(self, name: str) -> str:
        """After a build, say plainly when a module still needs configuring —
        Mysterium's image is ready but it has no identity until you import one."""
        try:
            prov, manifest = providers.load(name)
            ctx = providers.context_for(name, manifest)
            if prov.settings(ctx) and not prov.configured(ctx):
                return f"{name}: image ready — not configured yet; use Configure…"
        except providers.ProviderError:
            pass
        return f"{name}: image ready"


class ModulesDialog(Adw.Dialog):
    """The provider modules in a dialog of their own (the window's modules action)."""

    def __init__(self, toast=None, on_configured=None) -> None:
        super().__init__(title="Provider modules", content_width=560, content_height=520)
        page = Adw.PreferencesPage()
        self.group = ModulesGroup(toast, on_configured)
        page.add(self.group)
        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        view.set_content(page)
        self.set_child(view)


class LogsDialog(Adw.Dialog):
    """The recent logs of an exit's containers — the provider (its connection
    lines, any error) and the gateway — read-only, with Refresh. This is how you
    tell a Mysterium/VPN node that connected from one still trying, or stuck."""

    def __init__(self, ex, toast=None) -> None:
        self.ex = ex
        self._toast = toast
        super().__init__(title=f"{ex.name} · logs", content_width=860, content_height=680)
        header = Adw.HeaderBar()
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh")
        refresh.connect("clicked", lambda *_: self._load())
        header.pack_end(refresh)
        copy = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Copy all")
        copy.connect("clicked", self._copy)
        header.pack_start(copy)
        self.view = Gtk.TextView(
            editable=False,
            monospace=True,
            cursor_visible=False,
            left_margin=10,
            right_margin=10,
            top_margin=10,
            bottom_margin=10,
        )
        self.view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.buffer = self.view.get_buffer()
        self.buffer.set_text("reading…")
        scroller = Gtk.ScrolledWindow(vexpand=True, child=self.view)
        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(header)
        toolbar.set_content(scroller)
        self.set_child(toolbar)
        self._load()

    def _text(self) -> str:
        start, end = self.buffer.get_bounds()
        return self.buffer.get_text(start, end, False)

    def _copy(self, *_args) -> None:
        Gdk.Display.get_default().get_clipboard().set(self._text())
        if self._toast:
            self._toast("Logs copied")

    def _load(self) -> None:
        def done(entries) -> None:
            if not entries:
                self.buffer.set_text(
                    f"{self.ex.name} has no running containers.\n"
                    "Bring it up first, then reopen this to watch it connect."
                )
                return
            self.buffer.set_text(
                "\n\n".join(
                    f"==> {name} <==\n{text.rstrip() or '(no output yet)'}"
                    for name, text in entries
                )
            )

        worker.run(
            lambda: gateway.exit_logs(self.ex, lines=400),
            done,
            lambda exc: self.buffer.set_text(f"could not read the logs: {exc}"),
        )
