#!/bin/sh
# Disposable Linux amd64 documentation job.
set -eu
test "${CI:-}" = true
test -f /.dockerenv
test "$(id -u)" = 0
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
bootstrap=$(mktemp -d)
trap 'rm -rf -- "$bootstrap"' EXIT
node --input-type=module - "$bootstrap/bun.tgz" <<'JS'
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
const url = 'https://registry.npmjs.org/@oven/bun-linux-x64-musl/-/bun-linux-x64-musl-1.4.5.tgz';
const response = await fetch(url, {signal: AbortSignal.timeout(60000)});
if (!response.ok) throw new Error('Bun bootstrap download failed');
const bytes = Buffer.from(await response.arrayBuffer());
const expected = '10QoW/YfTgnURaGEaHpJCiXjLI2e5iTtfVDaA5JKcyUzaa1cq6cVUY9/Uq5XkYzvtRjHLRe9Oj/lTDIQcxy8HQ==';
if (createHash('sha512').update(bytes).digest('base64') !== expected)
  throw new Error('Bun bootstrap integrity mismatch');
writeFileSync(process.argv[2], bytes);
JS
tar -xzf "$bootstrap/bun.tgz" -C "$bootstrap"
installer=/usr/local/lib/node_modules/@oven/bun-linux-x64-musl
mkdir -p /usr/local/lib/node_modules/@oven
mv "$bootstrap/package" "$installer"
printf '%s  %s\n' cf5d285ddbe256785a5121a3c113191a6b577504976374c7cfd5aedca609b720 "$installer/bin/bun" | sha256sum -c -
test "$("$installer/bin/bun" --version)" = 1.4.5
rm -rf -- /usr/local/lib/node_modules/npm
rm -f -- /usr/local/bin/npm /usr/local/bin/npx
apk add --no-cache chromium=158.0.8127.107-r0 libexpat=2.11.0-r0 \
  libxslt=1.1.43-r4 mbedtls3=3.6.8-r0 libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 \
  libfontenc=1.1.10-r0 libxml2=2.13.9-r5 busybox=1.37.0-r32 \
  busybox-binsh=1.37.0-r32 ssl_client=1.37.0-r32
cd "$root/tools/docs"
"$installer/bin/bun" --eval '
const npm = (await Bun.file("package-lock.json").json()).packages;
const bun = Bun.JSONC.parse(await Bun.file("bun.lock").text()).packages;
const expected = new Set(Object.entries(npm).filter(([path]) => path).map(([path, pkg]) =>
  (pkg.name ?? path.split("node_modules/").pop()) + "@" + pkg.version + " " + pkg.integrity));
const actual = new Set(Object.values(bun).map(pkg => pkg[0] + " " + pkg.at(-1)));
if (actual.size !== expected.size || [...actual].some(pkg => !expected.has(pkg)))
  throw new Error("Mermaid lockfile package versions or integrity hashes differ");
'
PUPPETEER_SKIP_DOWNLOAD=true "$installer/bin/bun" install --frozen-lockfile --ignore-scripts
"$installer/bin/bun" audit --audit-level=high
