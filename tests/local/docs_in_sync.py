#!/usr/bin/env python3
"""The man page and the shell completions must name every subcommand and long option that `imaplane --help` shows.
Usage: docs_in_sync.py <imaplane binary>"""
import re, subprocess, sys
from pathlib import Path

BIN, ROOT = sys.argv[1], Path(__file__).resolve().parents[2]
run = lambda *a: subprocess.run([BIN, *a], capture_output=True, text=True).stdout
top = run('--help')
cmds = re.findall(r'^  ([a-z]+)\s', top.split('Commands:')[1].split('Options:')[0], re.M)
cmds = [c for c in cmds if c != 'help']
opts = {'(global)': set(re.findall(r'--[a-z][a-z-]+', top.split('Options:')[1]))}
for c in cmds:
    opts[c] = set(re.findall(r'--[a-z][a-z-]+', run(c, '--help').split('Options:')[1]))
files = {
    'man page': (ROOT / 'packaging/imaplane.1').read_text().replace('\\-', '-'),
    'bash': (ROOT / 'packaging/completions/imaplane.bash').read_text(),
    'zsh': (ROOT / 'packaging/completions/_imaplane').read_text(),
    'fish': (ROOT / 'packaging/completions/imaplane.fish').read_text(),
}
bad = []
for name, text in files.items():
    for c in cmds:
        if not re.search(rf'\b{c}\b', text):
            bad.append(f'{name}: subcommand {c}')
    for scope, os_ in opts.items():
        for o in os_:
            if o in ('--help', '--version'):
                continue
            if o not in text and o[2:] not in text:
                bad.append(f'{name}: option {o} ({scope})')
print('\n'.join('MISSING ' + b for b in bad) if bad else f'ok: {len(cmds)} subcommands, {sum(map(len, opts.values()))} options in man page and 3 completion files')
sys.exit(1 if bad else 0)
