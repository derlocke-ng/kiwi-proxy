"""A free exit for someone who has none: what the installed modules offer
without an account (kiwi-plugin-vpn: Riseup VPN), and adding one. Used by
`kiwi-proxy setup`, Kiwi Proxy's empty window and Kiwi Fox's first start.

kiwi-proxy names no provider here; a module says what it offers (its
free_sources hook) and builds the config (config_from).
"""

from __future__ import annotations

from dataclasses import dataclass

from . import exits, providers
from .models import Exit


@dataclass(frozen=True)
class Offer:
    module: str
    source: str  # the module's source id: "riseup", "riseup:paris"
    label: str  # "Riseup VPN (free)"
    detail: str  # "nearest: Paris"
    help: str | None  # the why, for a (?)


def offers() -> list[Offer]:
    """The free exits the installed modules offer, the first of each module
    being its suggestion. Asks the modules (and so the network); call it off
    the main loop. A module that fails offers nothing."""
    found: list[Offer] = []
    for name in providers.discover():
        try:
            for src in providers.free_sources(name):
                found.append(
                    Offer(
                        name,
                        src.id,
                        src.label,
                        src.detail or "",
                        providers.source_help(name, src.id),
                    )
                )
        except Exception:  # noqa: BLE001 - one module's trouble hides only its offer
            continue
    return found


def suggestion() -> Offer | None:
    """The one to offer someone without an exit: the first module's first."""
    found = offers()
    return found[0] if found else None


def add(offer: Offer, name: str | None = None) -> Exit:
    """Make an exit from an offer: the module builds its config (a Riseup
    certificate, for instance), checked like any. The name is the offer's
    unless given, made unique."""
    text = providers.config_from(offer.module, offer.source)
    base = name or offer.label.replace(" (free)", "").replace(",", "").strip() or "free"
    unique, n = base, 2
    while exits.find_by_name(unique):
        unique, n = f"{base} {n}", n + 1
    ep = exits.module_endpoint(offer.module, lease=None, country=None)
    ex = exits.create(unique, ep)
    ex.dns.mode = "resolver"  # a VPN exit resolves names itself, as `add --config` does
    exits.save(ex)
    try:
        exits.set_config(ex, text)
    except Exception:
        exits.delete(ex.id)
        raise
    return exits.load(ex.id)
