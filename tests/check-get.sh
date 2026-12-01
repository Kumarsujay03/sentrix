#!/usr/bin/env bash
# get-sentrix.sh, the one-step installer, against release downloads built the
# way release.yml builds them (served over file://), in a throwaway HOME:
# a good release installs; a tampered archive is refused.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok    $*"; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export HOME="$work/home"
mkdir -p "$HOME"
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS
# point systemctl --user and the session bus at nothing, so the real user
# manager is never reached (systemd may fall back to /run/user/$UID otherwise)
mkdir -p "$work/run"
chmod 700 "$work/run"
export XDG_RUNTIME_DIR="$work/run" DBUS_SESSION_BUS_ADDRESS="unix:path=$work/run/no-bus"
export PATH="$HOME/.local/bin:$PATH" SENTRIX_NO_PROGRESS=1
v="$(cat "$here/VERSION")"
bash "$here/tools/make-archives.sh" "$work/dl" >/dev/null
sed "s/@VERSION@/$v/" "$here/get-sentrix.sh" > "$work/dl/get-sentrix.sh"

# a bad checksum first: nothing may be installed
cp -r "$work/dl" "$work/bad"
echo "tampered" >> "$work/bad/sentrix-$v.tar.gz"
if SENTRIX_DOWNLOAD="file://$work/bad" sh "$work/bad/get-sentrix.sh" >"$work/bad.log" 2>&1; then
    fail "a tampered archive was installed"
fi
grep "checksum mismatch" "$work/bad.log" >/dev/null || fail "no checksum message: $(cat "$work/bad.log")"
[ ! -e "$HOME/.local/bin/sentrix" ] || fail "something was installed from a tampered archive"
ok "tampered archive refused, nothing installed"

# the real thing, piped into sh the way the README says
SENTRIX_DOWNLOAD="file://$work/dl" sh < "$work/dl/get-sentrix.sh" >"$work/good.log" 2>&1 ||
    fail "install failed: $(tail -20 "$work/good.log")"
[ "$(sentrix --version)" = "sentrix $v" ] || fail "sentrix --version: $(sentrix --version 2>&1)"
ok "piped into sh: sentrix $v installed"
bash "$here/tests/check-install.sh"
