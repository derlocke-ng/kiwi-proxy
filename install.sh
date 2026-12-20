#!/usr/bin/env bash
# install.sh — kiwi-proxy, installed by `kiwi` (see kiwi.manifest)
#
# User scope only: rootless podman needs no root, so a plain user install is
# fully functional and nothing outside $HOME is ever written.
#
#   KIWI_SCOPE  user        KIWI_PREFIX  ~/.local
#   KIWI_ACTION install|update|uninstall
#   KIWI_GUI    0 on a headless machine
#   KIWI_PURGE  1 only when the user asked for --purge
#
# Consumers (kiwi-fox, kiwi-pentesting) import the package from
# $KIWI_PREFIX/lib/kiwi-proxy, or call the kiwi-proxy command.
set -euo pipefail

KIWI_SCOPE="${KIWI_SCOPE:-user}"
KIWI_PREFIX="${KIWI_PREFIX:-$HOME/.local}"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP=kiwi-proxy
DESKTOP_ID=eu.kiwinetwork.KiwiProxy   # the GTK application id: entry and icon carry it
LIBDIR="$KIWI_PREFIX/lib/$APP"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}/$APP"
CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/$APP"
UNITDIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
# kiwi-fox kept its DNS data here before the split.
FOX_DATA="${XDG_DATA_HOME:-$HOME/.local/share}/kiwi-fox"

if [[ "$KIWI_SCOPE" != user ]]; then
    echo "install.sh: $APP is user-scope only; nothing to do for scope '$KIWI_SCOPE'"
    exit 0
fi

# The launcher's icon is replaced on update (it comes from kiwi-icons), and an
# icon-theme.cache that predates it keeps the old one in the app grid until the
# cache is rebuilt — the same refresh kiwi-updater does for its own icon.
refresh_desktop_caches() {
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -qtf "$KIWI_PREFIX/share/icons/hicolor" 2>/dev/null || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q "$KIWI_PREFIX/share/applications" 2>/dev/null || true
    fi
}

# An update never touches the files that run: the new ones are put beside them, tried,
# and take their place in one step. Whatever stops it before that (a full disk, a
# shutdown) leaves the installed version as it was. The same in kiwi-proxy, kiwi-fox
# and kiwi-custodia.
stage() {
    if [[ ! -e "$LIBDIR" && -d "$LIBDIR.old" ]]; then
        mv -T "$LIBDIR.old" "$LIBDIR"   # an update that ended between the two moves below
    fi
    rm -rf "$LIBDIR.old" "$LIBDIR".new.*
    NEW="$LIBDIR.new.$$"
    trap 'rm -rf "$NEW"' EXIT
    mkdir -p "$NEW" "$KIWI_PREFIX/bin"
}

starts() { # libdir module -> does the program there answer?
    PYTHONPATH="$1:${PROXY_LIB:-$1}" python3 -B -m "$2" --version >/dev/null 2>&1
}

activate() { # module
    if [[ -d "$LIBDIR" ]] && starts "$LIBDIR" "$1" && ! starts "$NEW" "$1"; then
        echo "install.sh: the new version does not start here; the installed one stays:" >&2
        PYTHONPATH="$NEW:${PROXY_LIB:-$NEW}" python3 -B -m "$1" --version 2>&1 | tail -3 >&2
        exit 1
    fi
    if [[ ! -e "$LIBDIR" ]]; then
        mv -T "$NEW" "$LIBDIR"
    elif ! mv -T --exchange "$NEW" "$LIBDIR" 2>/dev/null; then   # coreutils 9.5 and later
        mv -T "$LIBDIR" "$LIBDIR.old"
        mv -T "$NEW" "$LIBDIR"
        rm -rf "$LIBDIR.old"
    fi
    rm -rf "$NEW"   # after an exchange: the version before
}

put() { # file mode -> stdin into the file, in one step
    cat > "$1.new.$$"
    chmod "$2" "$1.new.$$"
    mv -T "$1.new.$$" "$1"
}

do_install() {
    stage
    cp -r "$SRC/src/kiwi_proxy" "$NEW/kiwi_proxy"
    cp -r "$SRC/containers" "$NEW/containers"
    cp -r "$SRC/server-module" "$NEW/server-module"
    activate kiwi_proxy

    put "$KIWI_PREFIX/bin/$APP" 755 <<EOW
#!/usr/bin/env bash
export PYTHONPATH="$LIBDIR\${PYTHONPATH:+:\$PYTHONPATH}"
exec python3 -m kiwi_proxy "\$@"
EOW

    if [[ "${KIWI_GUI:-1}" == 1 ]]; then
        put "$KIWI_PREFIX/bin/$APP-gui" 755 <<EOW
#!/usr/bin/env bash
export PYTHONPATH="$LIBDIR\${PYTHONPATH:+:\$PYTHONPATH}"
exec python3 -m kiwi_proxy.ui "\$@"
EOW
        # Entry and icon are named after the GTK application id, so GNOME links
        # the window to them; Exec is the launcher's absolute path, as the app
        # grid may not have ~/.local/bin on its PATH.
        mkdir -p "$KIWI_PREFIX/share/applications"
        sed "s|^Exec=.*|Exec=$KIWI_PREFIX/bin/$APP-gui|" "$SRC/data/$DESKTOP_ID.desktop" \
            > "$KIWI_PREFIX/share/applications/$DESKTOP_ID.desktop"
        install -Dm644 "$SRC/data/$DESKTOP_ID.svg" \
            "$KIWI_PREFIX/share/icons/hicolor/scalable/apps/$DESKTOP_ID.svg" 2>/dev/null || true
        rm -f "$KIWI_PREFIX/share/applications/$APP.desktop" \
            "$KIWI_PREFIX/share/icons/hicolor/scalable/apps/$APP.svg"   # the names before 0.3.1
        refresh_desktop_caches
    fi

    # Resolver stamps and blocklists kiwi-fox downloaded before the split are the
    # same files; take them rather than fetching them again.
    if [[ -d "$FOX_DATA/blocklists" && ! -e "$DATA/blocklists" ]]; then
        mkdir -p "$DATA"
        cp -r "$FOX_DATA/blocklists" "$DATA/blocklists"
        echo "took the DNS stamps and blocklists kiwi-fox had downloaded"
    fi

    mkdir -p "$UNITDIR"
    cat > "$UNITDIR/$APP-blocklists.service" <<EOW
[Unit]
Description=Refresh kiwi-proxy DNS blocklists
[Service]
Type=oneshot
ExecStart=$KIWI_PREFIX/bin/$APP dns update
ExecStart=-$KIWI_PREFIX/bin/$APP maintain
EOW
    cat > "$UNITDIR/$APP-blocklists.timer" <<EOW
[Unit]
Description=Refresh kiwi-proxy DNS blocklists daily
[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=2h
[Install]
WantedBy=timers.target
EOW
    # One exit kept up for as long as you are logged in (or always, with
    # `loginctl enable-linger`): systemctl --user enable --now kiwi-proxy@NAME
    cat > "$UNITDIR/$APP@.service" <<EOW
[Unit]
Description=kiwi-proxy exit %i
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$KIWI_PREFIX/bin/$APP up --no-measure %i
ExecStop=$KIWI_PREFIX/bin/$APP down %i
[Install]
WantedBy=default.target
EOW
    systemctl --user daemon-reload 2>/dev/null || true
    systemctl --user enable --now "$APP-blocklists.timer" 2>/dev/null || true

    echo "installed $APP to $KIWI_PREFIX"
    echo
    echo "First run needs one command — it builds the gateway image and fetches the"
    echo "DNS data (kiwi-fox's setup runs it for you):"
    echo
    echo "    $APP setup"
    echo
    echo "Then:  $APP add work socks5://host:port --expose 1081   &&   $APP up work"
    echo "   or: $APP-gui   (\"Kiwi Proxy\" in your app grid)"
}

do_update() { do_install; }

do_uninstall() {
    systemctl --user disable --now "$APP-blocklists.timer" 2>/dev/null || true
    rm -f "$UNITDIR/$APP-blocklists."{service,timer} "$UNITDIR/$APP@.service"
    systemctl --user daemon-reload 2>/dev/null || true
    rm -f "$KIWI_PREFIX/bin/$APP" "$KIWI_PREFIX/bin/$APP-gui"
    rm -f "$KIWI_PREFIX/share/applications/$DESKTOP_ID.desktop" \
        "$KIWI_PREFIX/share/applications/$APP.desktop"
    rm -f "$KIWI_PREFIX/share/icons/hicolor/scalable/apps/$DESKTOP_ID.svg" \
        "$KIWI_PREFIX/share/icons/hicolor/scalable/apps/$APP.svg"
    refresh_desktop_caches
    rm -rf "$LIBDIR"

    # An ordinary uninstall leaves exits, module state and secrets alone, so
    # reinstalling resumes where you left off. --purge deletes them.
    if [[ "${KIWI_PURGE:-0}" == 1 || "${2:-}" == --purge ]]; then
        echo "purging $DATA and $CONFIG — exits and their stored passwords are being deleted"
        rm -rf "$DATA" "$CONFIG"
    else
        echo "kept $DATA (pass --purge to remove exits and module state)"
    fi
    echo "uninstalled $APP"
}

case "${KIWI_ACTION:-${1:-install}}" in
    install)   do_install ;;
    update)    do_update ;;
    uninstall) do_uninstall "$@" ;;
    *) echo "usage: $0 install|update|uninstall [--purge]" >&2; exit 1 ;;
esac
