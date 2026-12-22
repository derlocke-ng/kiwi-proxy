"""Kiwi Proxy's preference pages besides Snapshots: DNS (what a new exit starts
with). Tor comes with step 6."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw  # noqa: E402

from .. import dns, prefs  # noqa: E402
from .help import explain  # noqa: E402

UPSTREAM_LABELS = {
    "quad9": "Quad9",
    "cloudflare": "Cloudflare",
    "google": "Google",
}


class DnsPage(Adw.PreferencesPage):
    def __init__(self) -> None:
        super().__init__(title="DNS", icon_name="network-server-symbolic")
        p = prefs.load()
        group = Adw.PreferencesGroup(title="New exits", description="What a new exit starts with")
        explain(
            group,
            "Each exit can be changed in its editor. The resolver runs in the exit's "
            "gateway and asks the chosen DNS-over-HTTPS services through the exit, the "
            "fastest that answers; the blocklist refuses ad, tracker and malware names "
            "for everything on the exit.",
            app="kiwi-proxy",
            anchor="dns",
        )
        self.block_row = Adw.SwitchRow(title="Block ads and trackers")
        self.block_row.set_active(p.new_exit_blocking)
        self._show_lists(p)
        self.block_row.connect("notify::active", self._on_block)
        group.add(self.block_row)
        self.add(group)
        services = Adw.PreferencesGroup(
            title="DNS services", description="the fastest that answers"
        )
        self.service_rows: dict[str, Adw.SwitchRow] = {}
        for name in dns.SERVICE_ORDER:
            row = Adw.SwitchRow(title=UPSTREAM_LABELS.get(name, name.title()))
            row.set_active(name in p.new_exit_upstreams)
            row.connect("notify::active", self._on_service)
            services.add(row)
            self.service_rows[name] = row
        self.add(services)
        self._guard_last()

    def _show_lists(self, p: prefs.Prefs) -> None:
        """The lists a new exit blocks with; off, it blocks nothing and says so."""
        lists = ", ".join(n.replace("-", " ") for n in p.new_exit_blocklists)
        self.block_row.set_subtitle(
            lists if p.new_exit_blocking else "off: new exits block nothing"
        )

    def _guard_last(self) -> None:
        """The one service left on cannot be switched off, and says why, instead of
        springing back on."""
        on = [r for r in self.service_rows.values() if r.get_active()]
        for row in self.service_rows.values():
            last = on == [row]
            row.set_sensitive(not last)
            row.set_subtitle("at least one stays on" if last else "")

    def _on_service(self, row, _param) -> None:
        chosen = [n for n, r in self.service_rows.items() if r.get_active()]
        if not chosen:  # not reachable through the window: the last one is greyed out
            row.set_active(True)
            return
        p = prefs.load()
        p.new_exit_upstreams, p.new_exit_upstream = chosen, chosen[0]
        prefs.save(p)
        self._guard_last()

    def _on_block(self, row, _param) -> None:
        p = prefs.load()
        p.new_exit_blocking = row.get_active()
        prefs.save(p)
        self._show_lists(p)
