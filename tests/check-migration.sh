#!/usr/bin/env bash
# Guardpost -> Sentrix. Installs Guardpost 1.0.0 (the v1.0.0 tag, or another
# old copy given as GUARDPOST_OLD=<folder>) in a throwaway HOME, gives it a
# setting, a report and threat feeds, then lets that old version's own updater
# install this tree from a bridge archive (guardpost-<v>.tar.gz, as
# release.yml publishes it) over file://. Then checks Sentrix took it all over.
#   bash tests/check-migration.sh
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok    $*"; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# a fresh HOME with no user systemd or session bus, so nothing real is touched
export HOME="$work/home"
mkdir -p "$HOME"
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS
# point systemctl --user and the session bus at nothing, so the real user
# manager is never reached (systemd may fall back to /run/user/$UID otherwise)
mkdir -p "$work/run"
chmod 700 "$work/run"
export XDG_RUNTIME_DIR="$work/run" DBUS_SESSION_BUS_ADDRESS="unix:path=$work/run/no-bus"
export PATH="$HOME/.local/bin:$PATH"

# 1. the old version, with a changed setting, a report and feeds
old="$work/old"
mkdir "$old"
if [ -n "${GUARDPOST_OLD:-}" ]; then
    cp -r "$GUARDPOST_OLD/." "$old/"
else
    git -C "$here" archive v1.0.0 | tar -x -C "$old"
fi
oldv="$(cat "$old/VERSION")"
bash "$old/install.sh" --update >/dev/null
[ "$(guardpost --version)" = "guardpost $oldv" ] || fail "old guardpost didn't install"
if [ -f "$HOME/.config/guardpost/guardpost.conf" ]; then
    sed -i 's/^# quiet_hours = .*/quiet_hours = [1, 6]/' "$HOME/.config/guardpost/guardpost.conf"
else
    echo '{"quiet_hours": [1, 6]}' > "$HOME/.config/guardpost/config.json"
fi
mkdir -p "$HOME/.local/state/guardpost/boot" "$HOME/.local/share/guardpost/feeds"
printf '[ Boot audit  Sun 01 Nov 08:00 ]\n\n-- Verdict\n   ! someone logged in at night\n' \
    > "$HOME/.local/state/guardpost/boot/2026-11-01_080000.txt"
echo marker > "$HOME/.local/share/guardpost/feeds/marker"
mkdir -p "$HOME/.cache/guardpost/scans"
ok "guardpost $oldv installed in a throwaway HOME"
v="$(cat "$here/VERSION")"

# 2. the release downloads, built the way release.yml builds them
bash "$here/tools/make-archives.sh" "$work" >/dev/null
for f in sentrix guardpost; do
    if [ ! -f "$work/$f-$v.tar.gz" ] || [ ! -f "$work/$f-$v.tar.gz.sha256" ]; then fail "release has no $f-$v.tar.gz"; fi
done
ok "release downloads: sentrix-$v and guardpost-$v (for Guardpost installs)"

# 3. the old updater installs it, exactly as `guardpost update` does once it
#    has found the release
python3 -I - "$HOME/.local/share/guardpost/app/current" "$v" "$work" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from guardpost import updater
v, work = sys.argv[2], sys.argv[3]
updater.install(v, f"file://{work}/guardpost-{v}.tar.gz", f"file://{work}/guardpost-{v}.tar.gz.sha256")
PY
ok "guardpost $oldv's updater installed $v from the bridge archive"

# 4. everything moved over
[ "$(sentrix --version)" = "sentrix $v" ] || fail "sentrix --version: $(sentrix --version 2>&1)"
ok "command: sentrix $v"
for d in .local/share/guardpost .config/guardpost .local/state/guardpost .cache/guardpost \
         .config/fish/conf.d/guardpost.fish; do
    [ ! -e "$HOME/$d" ] || fail "$HOME/$d is still there"
done
ok "no Guardpost folders left"
conf="$HOME/.config/sentrix/sentrix.conf"
[ -f "$conf" ] || fail "no sentrix.conf"
grep -q '^quiet_hours = \[1, 6\]' "$conf" || fail "the changed setting didn't come over: $(grep quiet_hours "$conf")"
! grep -qi guardpost "$conf" || fail "sentrix.conf still says guardpost"
sentrix config >/dev/null || fail "sentrix config reports a problem"
ok "settings moved, the changed one kept"
[ "$(git config --global --get init.templateDir)" = "$HOME/.config/sentrix/git-template" ] ||
    fail "init.templateDir: $(git config --global --get init.templateDir)"
case "$(readlink -f "$HOME/.config/sentrix/git-template/hooks/post-checkout")" in
    "$HOME/.local/share/sentrix/app/$v/hooks/post-checkout") ;;
    *) fail "clone hook points at $(readlink -f "$HOME/.config/sentrix/git-template/hooks/post-checkout")" ;;
esac
ok "git clone hook moved"
grep -q "# sentrix$" "$HOME/.bashrc" || fail "no sentrix line in ~/.bashrc"
! grep -q "# guardpost$" "$HOME/.bashrc" || fail "guardpost line left in ~/.bashrc"
if command -v fish >/dev/null; then
    [ -L "$HOME/.config/fish/conf.d/sentrix.fish" ] || fail "no fish wrapper"
fi
ok "shell wrappers switched"
[ -f "$HOME/.local/share/sentrix/feeds/marker" ] || fail "threat feeds didn't move"
ok "threat feeds moved"
sentrix reports | grep "Sun 01 Nov 08:00" >/dev/null || fail "the old report isn't listed: $(sentrix reports)"
sentrix report 1 --text | grep "someone logged in at night" >/dev/null || fail "the old report doesn't open"
ok "old reports listed and readable"
grep -q "DBusActivatable=true" "$HOME/.local/share/applications/io.github.kumarsujay03.Sentrix.desktop" ||
    fail "no report window .desktop file"
grep -q "sentrix viewer --gapplication-service" "$HOME/.local/share/dbus-1/services/io.github.kumarsujay03.Sentrix.service" ||
    fail "no D-Bus service file"
ok "report window files"
grep -q "sentrix bridge" "$HOME/.local/bin/guardpost" || fail "no guardpost bridge for open terminals"
[ "$(guardpost --version)" = "sentrix $v" ] || fail "the bridge doesn't run sentrix"
ok "old terminals: guardpost passes on to sentrix"
SENTRIX_NO_PROGRESS=1 timeout 120 sentrix boot --notify --delay 0 >/dev/null || true
[ ! -e "$HOME/.local/bin/guardpost" ] || fail "the login check didn't remove the bridge"
ls "$HOME/.local/state/sentrix/reports/"*-boot.json >/dev/null 2>&1 || fail "the login check saved no report"
ok "login check: report saved, bridge removed"

# 5. a second update (Sentrix to Sentrix) changes nothing that moved
bash "$HOME/.local/share/sentrix/app/current/install.sh" --update
grep -q '^quiet_hours = \[1, 6\]' "$conf" || fail "setting lost on a second update"
[ "$(grep -c '# sentrix$' "$HOME/.bashrc")" = 1 ] || fail "bash line added twice"
ok "updating again keeps everything"

bash "$HOME/.local/share/sentrix/app/current/uninstall.sh" >/dev/null
[ ! -e "$HOME/.local/bin/sentrix" ] || fail "uninstall left the command"
[ ! -e "$HOME/.local/share/applications/io.github.kumarsujay03.Sentrix.desktop" ] || fail "uninstall left the .desktop file"
! git config --global --get init.templateDir >/dev/null || fail "uninstall left init.templateDir"
ok "uninstall cleans up"
