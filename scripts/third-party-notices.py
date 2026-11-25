#!/usr/bin/env python3
"""Generate the shared license notice from the locked Linux release dependencies."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'THIRD-PARTY-NOTICES.txt'
TARGETS = ('x86_64-unknown-linux-musl', 'armv7-unknown-linux-musleabihf',
           'aarch64-unknown-linux-musl', 'mipsel-unknown-linux-musl')


def render():
    packages = {}
    for target in TARGETS:
        metadata = json.loads(subprocess.check_output([
            'cargo', 'metadata', '--locked', '--format-version', '1', '--filter-platform', target
        ], cwd=ROOT))
        for pkg in metadata['packages']:
            if pkg['id'] not in metadata['workspace_members']:
                packages[pkg['name'], pkg['version']] = pkg

    roots = {p['name']: Path(p['manifest_path']).parent for p in packages.values()}
    # These published crates declare their license but omit a standalone text.
    # Apache-2.0 is an offered option for the first three; selectors uses MPL-2.0.
    missing = {'fxhash': ('Apache-2.0', roots['libc'] / 'LICENSE-APACHE'),
               'mac': ('Apache-2.0', roots['libc'] / 'LICENSE-APACHE'),
               'match_token': ('Apache-2.0', roots['libc'] / 'LICENSE-APACHE'),
               'selectors': ('MPL-2.0', roots['cssparser'] / 'LICENSE')}

    index = ['Third-party Rust dependencies of Campus Auth Router',
             'The links below provide the unmodified source of each listed version.', '']
    texts = defaultdict(list)
    for (name, version), pkg in sorted(packages.items()):
        root = Path(pkg['manifest_path']).parent
        label = f'{name} {version}'
        index.append(f'{label} | {pkg["license"]} | https://crates.io/crates/{name}/{version}')
        files = [(p.relative_to(root).as_posix(), p) for p in sorted(root.rglob('*'))
                 if p.is_file() and re.match(r'^(LICEN[CS]E|COPYRIGHT|COPYING|NOTICE|UNLICENSE)($|[._-])',
                                             p.name, re.IGNORECASE)]
        if not files:
            if name not in missing:
                raise ValueError(f'Missing license text for {label}')
            license_id, path = missing[name]
            if license_id not in pkg['license']:
                raise ValueError(f'License changed for {label}')
            files = [(license_id, path)]
            if name == 'fxhash':
                index.append((root / 'lib.rs').read_text().split('\n\n', 1)[0])
        for filename, path in files:
            content = '\n'.join(line.rstrip() for line in path.read_text(encoding='utf-8').splitlines()).strip()
            if not content:
                raise ValueError(f'Empty license in {label}: {filename}')
            texts[content].append(f'{label} ({filename})')
    for content, entries in texts.items():
        index.extend(['', '=' * 72, *entries, '', content])
    return '\n'.join(index) + '\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    rendered = render()
    if args.check:
        if OUTPUT.read_text(encoding='utf-8') != rendered:
            raise SystemExit('Run python3 scripts/third-party-notices.py to refresh THIRD-PARTY-NOTICES.txt')
    else:
        OUTPUT.write_text(rendered, encoding='utf-8')
