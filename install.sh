#!/usr/bin/env bash
# Sentrix installer. No root needed; everything goes in your home folder.
#   ./install.sh            install, or update to this copy
#   ./install.sh --update   used by `sentrix update` (no first-run output)
# An install of Guardpost (the old name) is moved over: settings, reports,
# threat feeds, the git hook and the timers.
# Remove with: sentrix uninstall  (or ./uninstall.sh)
set -euo pipefail
src="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
mode="${1:-}"
version="$(cat "$src/VERSION")"
xdata="${XDG_DATA_HOME:-$HOME/.local/share}"
xcfg="${XDG_CONFIG_HOME:-$HOME/.config}"
xstate="${XDG_STATE_HOME:-$HOME/.local/state}"
xcache="${XDG_CACHE_HOME:-$HOME/.cache}"
data="$xdata/sentrix"
cfg="$xcfg/sentrix"
state="$xstate/sentrix"
units="$xcfg/systemd/user"
appid=io.github.kumarsujay03.Sentrix
say() { [ "$mode" = "--update" ] || echo "$@"; }
user_systemd() { command -v systemctl >/dev/null && systemctl --user show-environment >/dev/null 2>&1; }

command -v python3 >/dev/null || { echo "sentrix needs python3 (3.10 or newer)"; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "sentrix needs Python 3.10 or newer"; exit 1; }
command -v git >/dev/null || { echo "sentrix needs git"; exit 1; }

say "== sentrix $version"

# ---- Guardpost -> Sentrix: move an old install over (runs once)
old_data="$xdata/guardpost"
old_cfg="$xcfg/guardpost"
old_state="$xstate/guardpost"
if [ -e "$old_data" ] || [ -e "$old_cfg" ] || [ -e "$old_state" ] || [ -e "$units/guardpost-boot.service" ]; then
    say "== moving Guardpost over to Sentrix (settings, reports, feeds, hook, timers)"
    if user_systemd; then
        # A running guardpost-update.service is left alone: it may be the old
        # self-updater that started this script, and it ends by itself.
        systemctl --user stop guardpost-sweep.timer guardpost-update.timer guardpost-boot.service >/dev/null 2>&1 || true
        systemctl --user disable guardpost-boot.service guardpost-sweep.timer guardpost-update.timer >/dev/null 2>&1 || true
    fi
    for u in guardpost-boot.service guardpost-sweep.service guardpost-sweep.timer \
             guardpost-update.service guardpost-update.timer; do
        rm -f "$units/$u"
    done
    rm -rf "$units/guardpost-sweep.timer.d"
    if user_systemd; then
        systemctl --user daemon-reload || true
        systemctl --user reset-failed 'guardpost-*' >/dev/null 2>&1 || true
    fi
    # settings (sentrix config renames guardpost.conf below), reports, feeds
    if [ -d "$old_cfg" ] && [ ! -e "$cfg" ]; then mkdir -p "$xcfg"; mv "$old_cfg" "$cfg"; fi
    if [ -d "$old_state" ] && [ ! -e "$state" ]; then mkdir -p "$xstate"; mv "$old_state" "$state"; fi
    if [ -d "$old_data/feeds" ] && [ ! -e "$data/feeds" ]; then mkdir -p "$data"; mv "$old_data/feeds" "$data/feeds"; fi
    if [ "$(git config --global --get init.templateDir || true)" = "$old_cfg/git-template" ]; then
        git config --global init.templateDir "$cfg/git-template"
    fi
    # shell wrappers and the old command
    rm -f "$HOME/.config/fish/conf.d/guardpost.fish"
    for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
        [ -f "$rc" ] && sed -i '/# guardpost$/d' "$rc"
    done
    rm -f "$HOME/.local/bin/guardpost"
    # Terminals that are open now still have the old wrappers, which call
    # `guardpost`; this passes them on until the next login removes it.
    mkdir -p "$HOME/.local/bin"
    # shellcheck disable=SC2016  # $HOME is meant for the script, not expanded here
    printf '#!/bin/sh\n# sentrix bridge: Guardpost is now Sentrix. Removed at the next login.\nexec "$HOME/.local/bin/sentrix" "$@"\n' \
        > "$HOME/.local/bin/guardpost"
    chmod +x "$HOME/.local/bin/guardpost"
    # old program versions and caches (a leftover settings folder is kept)
    rm -rf "$old_data" "$xcache/guardpost"
    [ -d "$old_state" ] && say "   kept $old_state (a $state already existed)"
    [ -d "$old_cfg" ] && say "   kept $old_cfg (a $cfg already existed)"
fi

# each version in its own folder; `current` points at the one in use
app="$data/app/$version"
if [ "$src" != "$app" ]; then
    rm -rf "$app.new"
    mkdir -p "$data/app"
    cp -r "$src" "$app.new"
    rm -rf "$app.new/.git" "$app"
    mv "$app.new" "$app"
fi
ln -sfn "$app" "$data/app/current.new"
mv -T "$data/app/current.new" "$data/app/current"
cur="$data/app/current"
# keep the two newest versions, so a bad update can be rolled back by hand
find "$data/app" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*' | sort -V | head -n -2 | while read -r old; do
    [ "$old" = "$app" ] || rm -rf "$old"
done

say "== command: ~/.local/bin/sentrix"
mkdir -p "$HOME/.local/bin" "$cfg"
ln -sfn "$cur/bin/sentrix" "$HOME/.local/bin/sentrix"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) say "   add ~/.local/bin to your PATH" ;; esac

say "== check every git clone (post-checkout hook in git's template folder)"
tmpl="$cfg/git-template"
existing="$(git config --global --get init.templateDir || true)"
if [ -n "$existing" ] && [ "$existing" != "$tmpl" ]; then
    say "   git already uses the template folder $existing; link $cur/hooks/post-checkout into its hooks/ yourself"
else
    mkdir -p "$tmpl/hooks"
    if [ -d /usr/share/git-core/templates ]; then
        cp -rn /usr/share/git-core/templates/. "$tmpl/" 2>/dev/null || true
    fi
    ln -sfn "$cur/hooks/post-checkout" "$tmpl/hooks/post-checkout"
    git config --global init.templateDir "$tmpl"
    say "   on for new clones (check older ones with: sentrix scan <folder>)"
fi

say "== check npm/pip/yarn/pnpm/bun/uv/cargo/make installs"
if command -v fish >/dev/null; then
    mkdir -p "$HOME/.config/fish/conf.d"
    ln -sfn "$cur/shell/sentrix.fish" "$HOME/.config/fish/conf.d/sentrix.fish"
    say "   fish: on"
fi
line="[ -f '$cur/shell/sentrix.bash' ] && . '$cur/shell/sentrix.bash'  # sentrix"
touch "$HOME/.bashrc"
if grep -q "# sentrix$" "$HOME/.bashrc"; then
    sed -i "/# sentrix\$/c\\$line" "$HOME/.bashrc"
else
    printf '\n%s\n' "$line" >> "$HOME/.bashrc"
fi
say "   bash: on"
if [ -f "$HOME/.zshrc" ] && ! grep -q "# sentrix$" "$HOME/.zshrc"; then
    printf '\n%s\n' "$line" >> "$HOME/.zshrc"
    say "   zsh: on"
fi

# settings: create sentrix.conf (moving an old guardpost.conf or config.json
# over), or add settings that are new in this version, commented out
owner=""
[ -f "$cfg/sentrix.conf" ] || [ -f "$cfg/guardpost.conf" ] ||
    owner="$(gh api user --jq .login 2>/dev/null || git config --global --get github.user || true)"
result="$(python3 -I "$cur/bin/sentrix" config --init --owner "$owner")"
say "== settings: $cfg/sentrix.conf ($result; see them with: sentrix config)"

# report window: a click on a notification starts it through D-Bus activation,
# so nothing has to keep running to wait for the click
say "== report window (opens when you click a Sentrix notification, or: sentrix report)"
apps="$xdata/applications"
dbus="$xdata/dbus-1/services"
icons="$xdata/icons/hicolor/scalable/apps"
mkdir -p "$apps" "$dbus" "$icons"
# Only write a file when its content changes, and only then refresh the caches
# and the session bus. Rewriting the .desktop file and icon cache of an open
# app makes GNOME Shell rebuild its dock, and GNOME 50 can crash doing that
# (it ended the session during an update), so an update that changes nothing
# here touches nothing here.
put() {  # put FILE: stdin becomes FILE if different; returns 0 if it changed
    local tmp
    tmp="$(mktemp)"
    cat > "$tmp"
    if [ -f "$1" ] && cmp -s "$tmp" "$1"; then
        rm -f "$tmp"
        return 1
    fi
    mv "$tmp" "$1"
    chmod 644 "$1"
    return 0
}
desktop_changed=0
bus_changed=0
put "$icons/$appid.svg" < "$cur/share/sentrix.svg" && desktop_changed=1
put "$apps/$appid.desktop" <<EOF && desktop_changed=1
[Desktop Entry]
Type=Application
Name=Sentrix
Comment=Scan for malware, see clone and install checks, login checks and reports
Exec=$HOME/.local/bin/sentrix app
Icon=$appid
Terminal=false
Categories=System;Security;
Keywords=security;malware;audit;report;
DBusActivatable=true
StartupNotify=true
EOF
put "$dbus/$appid.service" <<EOF && bus_changed=1
[D-BUS Service]
Name=$appid
Exec=$HOME/.local/bin/sentrix viewer --gapplication-service
EOF
if [ "$desktop_changed" = 1 ]; then
    if command -v update-desktop-database >/dev/null; then
        update-desktop-database -q "$apps" 2>/dev/null || true
    fi
    if command -v gtk-update-icon-cache >/dev/null; then
        gtk-update-icon-cache -q -t "$xdata/icons/hicolor" 2>/dev/null || true
    fi
fi
if [ "$bus_changed" = 1 ] && [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] && command -v gdbus >/dev/null; then
    # make the session bus read the new service file now, not at the next login
    gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
        --method org.freedesktop.DBus.ReloadConfig >/dev/null 2>&1 || true
fi
# The window needs GTK 4 for Python. The default python3 may be a conda/pyenv/brew
# one without it while the system Python has it; the app then uses the system one,
# so only offer to install when neither can load GTK 4.
gtk_ok() { "$1" -c 'import gi; gi.require_version("Gtk", "4.0"); from gi.repository import Gtk; gi.require_foreign("cairo")' >/dev/null 2>&1; }
if ! gtk_ok python3 && ! { [ -x /usr/bin/python3 ] && gtk_ok /usr/bin/python3; }; then
    # shellcheck disable=SC1091  # a system file, not part of the repo
    osid="$( (. /etc/os-release 2>/dev/null; echo " ${ID:-} ${ID_LIKE:-} ") )"
    case "$osid" in
        *" debian "*|*" ubuntu "*) gtkcmd="sudo apt-get install -y python3-gi python3-gi-cairo gir1.2-gtk-4.0" ;;
        *" fedora "*|*" rhel "*|*" centos "*) gtkcmd="sudo dnf install -y python3-gobject gtk4" ;;
        *" arch "*) gtkcmd="sudo pacman -S --needed --noconfirm python-gobject python-cairo gtk4" ;;
        *suse*) gtkcmd="sudo zypper --non-interactive install python3-gobject python3-gobject-cairo typelib-1_0-Gtk-4_0" ;;
        *) gtkcmd="" ;;
    esac
    # ask on the terminal itself (works with curl | sh too); never in the silent
    # daily update, and never without a terminal to ask on
    if [ "$mode" != "--update" ] && [ -n "$gtkcmd" ] && { : < /dev/tty; } 2>/dev/null; then
        printf '   The Sentrix app window needs GTK 4 for Python (and its cairo part for the shield and scan\n' > /dev/tty
        printf '   animation), which is not fully installed.\n' > /dev/tty
        printf '   Install it now? It runs: %s (asks for your password) [Y/n] ' "$gtkcmd" > /dev/tty
        read -r answer < /dev/tty || answer=n
        case "$answer" in
            n*|N*) echo "   skipped. Later: $gtkcmd   (the terminal commands work without it)" ;;
            *)
                # shellcheck disable=SC2086,SC2024  # split into arguments on purpose; the terminal is input for sudo itself
                if ! $gtkcmd < /dev/tty && [ "${gtkcmd#sudo apt-get}" != "$gtkcmd" ]; then
                    sudo apt-get update < /dev/tty && $gtkcmd < /dev/tty  # stale package lists
                fi
                if gtk_ok python3 || gtk_ok /usr/bin/python3; then
                    echo "   GTK 4 for Python installed: the app is ready (sentrix app)"
                else
                    echo "   GTK 4 still isn't loadable; check with: sentrix app --check"
                fi
                ;;
        esac
    else
        say "   needs GTK 4 for Python${gtkcmd:+: $gtkcmd} (until then reports open as text)"
    fi
fi

if user_systemd; then
    mkdir -p "$units"
    units_changed=0
    for u in sentrix-boot.service sentrix-sweep.service sentrix-sweep.timer \
             sentrix-update.service sentrix-update.timer; do
        if [ "$(readlink "$units/$u" 2>/dev/null)" != "$cur/system/$u" ]; then
            ln -sfn "$cur/system/$u" "$units/$u"
            units_changed=1
        elif [ "$(systemctl --user show -p NeedDaemonReload --value "$u" 2>/dev/null)" = yes ]; then
            units_changed=1  # same link, but this version changed the unit file
        fi
    done
    # the links point through `current`, so a new version needs no reload
    # unless a link is new
    if [ "$units_changed" = 1 ]; then
        systemctl --user daemon-reload
    fi
    systemctl --user enable sentrix-boot.service >/dev/null 2>&1 || true
    systemctl --user enable --now sentrix-sweep.timer sentrix-update.timer >/dev/null 2>&1 || true
    python3 -I "$cur/bin/sentrix" config --apply-schedule || true
    say "== timers: login check at login, sweep weekly, updates daily (each runs, reports and exits)"
else
    say "== no systemd user session: run 'sentrix boot', 'sentrix sweep' and 'sentrix update' yourself"
fi

if [ "$mode" != "--update" ]; then
    for tool in yara clamscan; do
        command -v "$tool" >/dev/null || echo "   optional: install ${tool/clamscan/clamav} for its malware signatures (see README)"
    done
    echo "== first baseline"
    "$HOME/.local/bin/sentrix" boot >/dev/null 2>&1 || true
    "$HOME/.local/bin/sentrix" update --feeds-only --quiet || true
    echo "   done. Open a new terminal so the install checks start."
fi
