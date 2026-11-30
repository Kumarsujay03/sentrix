#!/usr/bin/env bash
# Removes sentrix. Keeps your reports in ~/.local/state/sentrix and your
# settings in ~/.config/sentrix/sentrix.conf.
set -uo pipefail
xdata="${XDG_DATA_HOME:-$HOME/.local/share}"
data="$xdata/sentrix"
cfg="${XDG_CONFIG_HOME:-$HOME/.config}/sentrix"
units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
appid=io.github.kumarsujay03.Sentrix
if command -v systemctl >/dev/null; then
    systemctl --user disable --now sentrix-boot.service sentrix-sweep.timer sentrix-update.timer >/dev/null 2>&1
fi
for u in sentrix-boot.service sentrix-sweep.service sentrix-sweep.timer sentrix-update.service sentrix-update.timer; do
    rm -f "$units/$u"
done
rm -rf "$units/sentrix-sweep.timer.d"
command -v systemctl >/dev/null && systemctl --user daemon-reload 2>/dev/null
[ "$(git config --global --get init.templateDir)" = "$cfg/git-template" ] && git config --global --unset init.templateDir
rm -rf "$cfg/git-template" "$data/app"
rm -f "$HOME/.config/fish/conf.d/sentrix.fish" "$HOME/.local/bin/sentrix"
grep -qs "# sentrix bridge" "$HOME/.local/bin/guardpost" && rm -f "$HOME/.local/bin/guardpost"
rm -f "$xdata/applications/$appid.desktop" "$xdata/dbus-1/services/$appid.service" \
      "$xdata/icons/hicolor/scalable/apps/$appid.svg"
for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    [ -f "$rc" ] && sed -i '/# sentrix$/d' "$rc"
done
echo "sentrix removed. Clones made while it was on keep a post-checkout hook;"
echo "it does nothing now that the sentrix command is gone."
