#!/bin/sh
# Sentrix in one step: downloads the latest release, checks its SHA-256 and
# installs it in your home folder (no root). It then keeps itself up to date.
#
#   curl -fsSL https://github.com/Kumarsujay03/sentrix/releases/latest/download/get-sentrix.sh | sh
#
# Read it first if you like (it's short):
#   curl -fsSLO https://github.com/Kumarsujay03/sentrix/releases/latest/download/get-sentrix.sh
#   less get-sentrix.sh && sh get-sentrix.sh
set -eu

repo="${SENTRIX_REPO:-Kumarsujay03/sentrix}"
base="${SENTRIX_DOWNLOAD:-https://github.com/$repo/releases/latest/download}"
version="@VERSION@"  # the release workflow writes the version in here

say() { printf '%s\n' "$*"; }
die() { printf 'sentrix: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" != 0 ] || die "run this as yourself, not as root: Sentrix installs into your home folder"
for tool in python3 git tar; do
    command -v "$tool" >/dev/null 2>&1 || die "needs $tool (on Debian/Ubuntu: sudo apt install $tool)"
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "needs Python 3.10 or newer"
command -v bash >/dev/null 2>&1 || die "needs bash"

fetch() {  # fetch URL FILE
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        die "needs curl or wget"
    fi
}

case "$version" in
    @*)  # not a release copy (run from a checkout): ask GitHub for the latest
        version="$(fetch "https://api.github.com/repos/$repo/releases/latest" /dev/stdout |
            python3 -c 'import json, sys; print(json.load(sys.stdin)["tag_name"].lstrip("v"))')" ||
            die "couldn't find the latest release"
        base="${SENTRIX_DOWNLOAD:-https://github.com/$repo/releases/download/v$version}"
        ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM
name="sentrix-$version.tar.gz"
say "== downloading Sentrix $version"
fetch "$base/$name" "$tmp/$name" || die "download failed: $base/$name"
fetch "$base/$name.sha256" "$tmp/$name.sha256" || die "download failed: $base/$name.sha256"

want="$(cut -d' ' -f1 < "$tmp/$name.sha256")"
if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum "$tmp/$name" | cut -d' ' -f1)"
else
    got="$(shasum -a 256 "$tmp/$name" | cut -d' ' -f1)"
fi
if [ -z "$want" ] || [ "$want" != "$got" ]; then
    die "checksum mismatch, not installing (got $got, release says $want)"
fi
say "== checksum ok ($got)"

tar -xzf "$tmp/$name" -C "$tmp"
[ -f "$tmp/sentrix-$version/install.sh" ] || die "the archive has no install.sh"
bash "$tmp/sentrix-$version/install.sh"
