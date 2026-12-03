#!/usr/bin/env python3
"""auto_recover_not_sent: proof-based automatic recovery, on real disposable Dovecot servers.

Needs the fault-injection build (separate target dir). The first message is killed at a deterministic point, then
`migrate` is rerun with and without `auto_recover_not_sent = true`:

  * default (off): the prepared uncertain transfer stays uncertain (unchanged behaviour);
  * on, durable fence still `prepared`: recovered, retried, exact copies, audited as automatic, named in the report;
  * on, literal already authorized: never touched, never resent;
  * on, an identical message already sits at the destination: never touched (attribution is the right tool).

  python3 tests/local/auto_recover.py target/fault-tests/release/imaplane
"""
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

from e2e import PASSWORD, ROOT
from freshness import require_fresh
from harness import DovecotLab

BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / 'target/fault-tests/debug/imaplane').resolve()
require_fresh(BINARY, 'fault-injection binary')
FIRST = b'From: source@example.test\r\nSubject: first\r\n\r\nfirst body\r\n'
BODIES = [FIRST, b'Subject: second\r\n\r\nsecond\r\n', b'Subject: third\r\n\r\nlast\r\n']


def run(cfg, action='migrate', expected=0, point=None, extra=()):
    env = os.environ.copy()
    env.pop('IMAPLANE_FAULT_POINT', None)
    if point:
        env['IMAPLANE_FAULT_POINT'] = point
    p = subprocess.run([str(BINARY), action, '--config', str(cfg), '--json', *extra], env=env, capture_output=True, text=True, timeout=90)
    assert p.returncode == expected, (action, point, p.returncode, p.stdout, p.stderr)
    assert PASSWORD not in p.stdout + p.stderr
    return json.loads(p.stdout) if p.stdout else None


def enable_auto(cfg):
    cfg.write_text('auto_recover_not_sent = true\n' + cfg.read_text())
    cfg.chmod(0o600)


def journal(root, name, sql):
    with sqlite3.connect(root / name / 'journal.sqlite3') as db:
        return db.execute(sql).fetchall()


def appends(proxies):
    return sum(verb == 'APPEND' for verb, _ in proxies[1].commands)


with tempfile.TemporaryDirectory(prefix='imaplane-auto-recover-') as temporary:
    root = Path(temporary)
    with DovecotLab(root) as lab:
        lab.seed(BODIES)

        # 1. Default: unchanged. A prepared uncertain transfer is NOT touched by migrate.
        cfg, dst, proxies = lab.config('off')
        run(cfg, expected=-signal.SIGKILL, point='after_begin_append')
        assert journal(root, 'off', "select phase from append_attempts") == [('prepared',)]
        report = run(cfg, expected=2)
        assert any(e['result'] == 'uncertain' and e['source_uid'] == 1 for e in report['entries']), report['entries']
        assert journal(root, 'off', 'select count(*) from recovery_events') == [(0,)]
        assert not any('automatically' in w for w in report.get('warnings', []))
        print('PASS default off: a prepared uncertain transfer stays uncertain and nothing is recovered', flush=True)

        # 2. On, fence still prepared: recovered, retried, exact copies, audited, named in the report.
        cfg, dst, proxies = lab.config('on')
        enable_auto(cfg)
        run(cfg, expected=-signal.SIGKILL, point='after_begin_append')
        assert journal(root, 'on', "select state from transfers where uid=1") == [('uncertain',)]
        report = run(cfg)
        assert report['complete'], report
        lab.check(dst)
        events = journal(root, 'on', 'select uid, evidence from recovery_events')
        assert len(events) == 1 and events[0][0] == 1 and 'automatic recovery' in events[0][1], events
        assert any('returned to planned automatically' in w and '[1]' in w for w in report['warnings']), report['warnings']
        assert journal(root, 'on', "select count(*) from transfers where state='confirmed'") == [(3,)]
        assert appends(proxies) == 3, 'message 1 was appended exactly once in total (the killed attempt never sent a literal)'
        assert run(cfg)['complete'] and appends(proxies) == 3
        print('PASS auto on, fence prepared: recovered, retried once, exact copies, audited as automatic, named in the report', flush=True)

        # 3. On, but the literal was authorized before the kill: never recovered, never resent.
        cfg, dst, proxies = lab.config('authorized')
        enable_auto(cfg)
        run(cfg, expected=-signal.SIGKILL, point='after_authorize_literal')
        assert journal(root, 'authorized', "select phase from append_attempts") == [('literal_authorized',)]
        before = appends(proxies)
        report = run(cfg, expected=2)
        assert any(e['result'] == 'uncertain' and e['source_uid'] == 1 for e in report['entries']), report['entries']
        assert journal(root, 'authorized', 'select count(*) from recovery_events') == [(0,)]
        assert journal(root, 'authorized', "select state from transfers where uid=1") == [('uncertain',)]
        assert appends(proxies) == before + 2, 'only the two other messages were appended; message 1 was not resent'
        print('PASS auto on, literal authorized: never recovered automatically and never resent', flush=True)

        # 4. On, fence prepared, but an identical message already sits at the destination: left for `resolve`.
        cfg, dst, proxies = lab.config('candidate')
        enable_auto(cfg)
        run(cfg, expected=-signal.SIGKILL, point='after_begin_append')
        assert dst.append('INBOX', None, '"02-Jan-2020 03:04:05 +0000"', FIRST)[0] == 'OK'
        report = run(cfg, expected=2)
        entry = next(e for e in report['entries'] if e['source_uid'] == 1)
        assert entry['result'] == 'uncertain' and len(entry['candidate_uids']) == 1, entry
        assert any('NOT recovered automatically' in w and 'resolve' in w for w in report['warnings']), report['warnings']
        assert journal(root, 'candidate', 'select count(*) from recovery_events') == [(0,)]
        run(cfg, 'resolve', 2, extra=['--folder', 'INBOX', '--uid', '1', '--destination-uid', str(entry['candidate_uids'][0])])
        assert run(cfg)['complete']
        print('PASS auto on, identical message at the destination: not recovered; resolve then completes without a duplicate', flush=True)

print('ALL PASSED')
