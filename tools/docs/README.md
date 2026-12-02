# Documentation build dependencies

These are build-only dependencies. The broker runtime does not install them.
Keep documentation builds separate from signing, enrollment and deployment
credentials.

The MkDocs lock targets Linux amd64 and CPython 3.12. Every package version and
selected wheel hash is fixed. The Mermaid package lock fixes the complete npm
dependency graph; install with lifecycle scripts disabled. Chromium is supplied
by the signed operating-system package repository, not a Puppeteer download.

From the repository root, in the corresponding disposable CI container:

```sh
# Python 3.12 / Linux amd64
python3 -m venv .docs-venv
.docs-venv/bin/python -m pip install --require-hashes --only-binary=:all: -r tools/docs/requirements.txt
.docs-venv/bin/python -m pip check
.docs-venv/bin/python -m mkdocs build --strict -f mkdocs.yml -d site
python3 tools/check-doc-links.py .

# Maintained Node LTS / Alpine with Chromium installed
sh tools/docs/install-mermaid.sh
node tools/extract-mermaid.js docs artifacts/mermaid
for diagram in artifacts/mermaid/*.mmd; do
  tools/docs/node_modules/.bin/mmdc -p tools/docs/puppeteer-config.json \
    --quiet --input "$diagram" --output "$diagram.svg"
done
```

The container-only Puppeteer configuration preserves the previous documentation
renderer convention of disabling Chromium's sandbox. Run it only in a disposable
build container without application or deployment secrets; this is not a browser
configuration for the broker or a user workstation.

Refresh both locks deliberately and review security reports before updating
their pins. The requirements were resolved from MkDocs Material 9.8.1 and pip
26.3 for CPython 3.12 Linux wheels. Mermaid CLI is 12.2.0. The lock generation
used no package lifecycle scripts and included no optional MkDocs imaging/git
plugins. Ordinary strict site generation and Mermaid rendering remain required
CI checks; a clean lockfile scan alone does not prove either works.

The Node job installs dependencies with the digest-verified Linux amd64 musl
build of Bun 1.4.5. It checks the package versions and integrity hashes in
`bun.lock` against `package-lock.json`, installs with a frozen lock and disabled
lifecycle scripts, and runs Bun's advisory audit. Node runs the renderer.
The inventory retains the distributed installer package manifest, actual binary
hash, installed library manifests, and Alpine package database. Trivy recognizes
the installer package metadata. Its native binary format limits visibility into
the libraries compiled into that executable.
