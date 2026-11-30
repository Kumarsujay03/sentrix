#!/usr/bin/env bash
# Checks an installed sentrix (CI runs it after install.sh).
set -euo pipefail
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok    $*"; }
here="$(cd "$(dirname "$0")/.." && pwd)"
data="${XDG_DATA_HOME:-$HOME/.local/share}/sentrix"
cfg="${XDG_CONFIG_HOME:-$HOME/.config}/sentrix"
export PATH="$HOME/.local/bin:$PATH"

[ "$(sentrix --version)" = "sentrix $(cat "$here/VERSION")" ] || fail "sentrix --version: $(sentrix --version)"
ok "command, version $(cat "$here/VERSION")"
if [ ! -L "$data/app/current" ] || [ ! -f "$data/app/current/install.sh" ]; then fail "no versioned install in $data/app"; fi
ok "versioned install: $(readlink "$data/app/current")"
[ "$(git config --global --get init.templateDir)" = "$cfg/git-template" ] || fail "init.templateDir not set"
[ -x "$cfg/git-template/hooks/post-checkout" ] || fail "post-checkout hook missing"
ok "git clone hook"
grep -q "# sentrix$" "$HOME/.bashrc" || fail "bash wrappers not in ~/.bashrc"
ok "bash wrappers"
[ -f "$cfg/sentrix.conf" ] || fail "no sentrix.conf"
sentrix config >/dev/null || fail "sentrix config reports a problem"
for name in boot_check owners quiet_hours clone_check install_check package_check ask_on trusted_owners \
            sweep_every sweep_folders use_yara use_clamav notify_all_clear auto_update online_lookups; do
    grep -Eq "^(# )?$name = " "$cfg/sentrix.conf" || fail "setting $name isn't listed in sentrix.conf"
done
ok "settings: every setting listed in sentrix.conf"
sentrix scan "$here" >/dev/null || fail "sentrix scan of its own source said DANGER"
ok "sentrix scans its own source as not dangerous"
[ -f "${XDG_DATA_HOME:-$HOME/.local/share}/applications/io.github.kumarsujay03.Sentrix.desktop" ] || fail "no report window .desktop file"
sentrix report --text >/dev/null || fail "sentrix report --text failed"
ok "report window files; sentrix report opens the newest report"
