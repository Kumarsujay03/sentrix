#!/usr/bin/env bash
# Builds the release downloads into <dir>:
#   sentrix-<v>.tar.gz   (+ .sha256)  what `sentrix update` installs
#   guardpost-<v>.tar.gz (+ .sha256)  the same files under the old name
# Every release must carry both. Copies installed as Guardpost 1.x only look
# for guardpost-<v>.tar.gz with a guardpost-<v>/ folder in it; without it they
# never update, and one that missed a release (laptop off, auto_update off)
# needs the next one to have it too. Used by release.yml and
# tests/check-migration.sh, so the test checks exactly what gets published.
#   tools/make-archives.sh dist
set -euo pipefail
cd "$(dirname "$0")/.."
out="$(mkdir -p "$1" && cd "$1" && pwd)"
v="$(cat VERSION)"
for name in sentrix guardpost; do
    git ls-files -co --exclude-standard | while IFS= read -r f; do
        [ -e "$f" ] && printf '%s\0' "$f"
    done | tar --null -T - --sort=name --transform "s,^,$name-$v/," -czf "$out/$name-$v.tar.gz"
    tar -tzf "$out/$name-$v.tar.gz" | grep -x "$name-$v/install.sh" >/dev/null || { echo "no install.sh in $name-$v.tar.gz"; exit 1; }
    (cd "$out" && sha256sum "$name-$v.tar.gz" > "$name-$v.tar.gz.sha256")
done
echo "$out: sentrix-$v.tar.gz guardpost-$v.tar.gz (+ .sha256)"
