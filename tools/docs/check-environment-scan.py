"""Reject a green-looking docs report when its OS/package analysis is missing."""
import json
from pathlib import Path
import sys


def verify(path, kind):
    report = json.loads(Path(path).read_text())
    expected = {'python': ('ubuntu', 'mkdocs-material', '9.8.1'),
                'node': ('alpine', '@mermaid-js/mermaid-cli', '12.2.0')}[kind]
    if report.get('Metadata', {}).get('OS', {}).get('Family') != expected[0]:
        raise ValueError('Documentation operating-system analysis is missing')
    results = report.get('Results', [])
    os_packages = [p for r in results if r.get('Class') == 'os-pkgs' for p in r.get('Packages', [])]
    if len(os_packages) < 50:
        raise ValueError('Documentation native package inventory is incomplete')
    packages = [p for r in results for p in r.get('Packages', [])]
    prefix = 'opt/docs-venv/' if kind == 'python' else 'opt/docs-node/node_modules/'
    if not any(p.get('Name') == expected[1] and p.get('Version') == expected[2]
               and p.get('FilePath', '').lstrip('/').startswith(prefix) for p in packages):
        raise ValueError('Documentation application dependency analysis is missing')
    if kind == 'node' and not any(p.get('Name') == '@oven/bun-linux-x64-musl' and p.get('Version') == '1.4.5'
                                  and p.get('FilePath', '').lstrip('/').startswith(
                                      'usr/local/lib/node_modules/@oven/bun-linux-x64-musl/') for p in packages):
        raise ValueError('Documentation installer analysis is missing')
    return len(os_packages), len(packages)


if __name__ == '__main__':
    native, total = verify(*sys.argv[1:])
    print(f'Documentation scan coverage verified: {native} OS packages, {total} total packages.')
