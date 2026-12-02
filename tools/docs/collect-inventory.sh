#!/bin/sh
# Preserve actual package databases for an independent Trivy rootfs scan job.
set -eu
kind=$1
out=$2
test ! -e "$out"
files=$(mktemp)
trap 'rm -f -- "$files"' EXIT
mkdir -p "$out/etc"
cp /etc/os-release "$out/etc/os-release"
for file in /etc/lsb-release /etc/debian_version; do
  if [ -f "$file" ]; then cp "$file" "$out/etc/"; fi
done
case "$kind" in
  python)
    mkdir -p "$out/var/lib/dpkg"
    cp /var/lib/dpkg/status "$out/var/lib/dpkg/status"
    cp tools/docs/requirements.txt "$out/requirements.txt"
    venv="${CI_PROJECT_DIR:-.}/.docs-venv"
    test -d "$venv/lib/python3.12/site-packages"
    find "$venv/lib/python3.12/site-packages" -path '*.dist-info/METADATA' -type f > "$files"
    while IFS= read -r file; do
      relative=${file#"$venv/"}
      mkdir -p "$out/opt/docs-venv/$(dirname "$relative")"
      cp "$file" "$out/opt/docs-venv/$relative"
    done < "$files"
    ;;
  node)
    mkdir -p "$out/lib/apk/db"
    cp /lib/apk/db/installed "$out/lib/apk/db/installed"
    cp tools/docs/package-lock.json "$out/package-lock.json"
    installer=/usr/local/lib/node_modules/@oven/bun-linux-x64-musl
    mkdir -p "$out$installer"
    cp "$installer/package.json" "$out$installer/package.json"
    sha256sum "$installer/bin/bun" > "$out/bun.sha256"
    test -d tools/docs/node_modules
    find tools/docs/node_modules -name package.json -type f > "$files"
    while IFS= read -r file; do
      relative=${file#tools/docs/}
      mkdir -p "$out/opt/docs-node/$(dirname "$relative")"
      cp "$file" "$out/opt/docs-node/$relative"
    done < "$files"
    ;;
  *) echo 'Unknown documentation inventory kind' >&2; exit 64 ;;
esac
