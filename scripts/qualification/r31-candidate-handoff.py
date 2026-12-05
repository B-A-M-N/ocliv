#!/usr/bin/env python3
"""Replace an isolated candidate listener, with immediate recovery.

Runs as an unprivileged staging user. Never operates on the production relay or its data.
The old candidate database is copied with SQLite's online backup API and the
old publisher profile is copied into a separate HOME before the handoff.
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

CANDIDATE_HOST = 'candidate.example.com'
PROFILE_NAME = 'fixture'
PUBLICATION_NAME = 'fixture-publication'


def configure():
    global BASE, OLD, NEW, BIN, OLD_SHA, NEW_SHA, COMMIT, CANDIDATE_HOST, PROFILE_NAME, PUBLICATION_NAME
    BASE = pathlib.Path(os.environ['OCLIV_QUAL_STAGING_ROOT']).resolve(strict=True)
    if BASE == pathlib.Path.home() or pathlib.Path.home() not in BASE.parents:
        raise SystemExit('staging root must be a dedicated directory under the staging user home')
    OLD = BASE / 'old-candidate'
    NEW = BASE / 'new-candidate'
    BIN = pathlib.Path(os.environ['OCLIV_QUAL_CANDIDATE_BINARY']).resolve(strict=True)
    OLD_SHA = os.environ['OCLIV_QUAL_OLD_SHA256']
    NEW_SHA = os.environ['OCLIV_QUAL_CANDIDATE_SHA256']
    COMMIT = os.environ['OCLIV_QUAL_CANDIDATE_COMMIT']
    CANDIDATE_HOST = os.environ['OCLIV_QUAL_CANDIDATE_HOST']
    PROFILE_NAME = os.environ['OCLIV_QUAL_PUBLISHER_PROFILE']
    PUBLICATION_NAME = os.environ['OCLIV_QUAL_PUBLICATION_NAME']
    if BASE not in BIN.parents or OLD.resolve() != OLD or (OLD / 'data').resolve() != OLD / 'data':
        raise SystemExit('candidate inputs must remain in isolated staging')
    for value, pattern in ((OLD_SHA, '[0-9a-f]{64}'), (NEW_SHA, '[0-9a-f]{64}'),
                           (COMMIT, '[0-9a-f]{40}'), (CANDIDATE_HOST, '[a-z0-9-]+(?:[.][a-z0-9-]+)+'),
                           (PROFILE_NAME, '[a-zA-Z0-9_-]+'), (PUBLICATION_NAME, '[a-zA-Z0-9_-]+')):
        if not re.fullmatch(pattern, value):
            raise SystemExit('invalid candidate identity or staging configuration')


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for data in iter(lambda: f.read(1024 * 1024), b''):
            h.update(data)
    return h.hexdigest()


def process(pid, expected):
    p = pathlib.Path('/proc') / str(pid)
    if p.stat().st_uid != os.getuid():
        raise RuntimeError(f'old {expected} process identity changed')
    args = [os.fsdecode(x) for x in (p / 'cmdline').read_bytes().split(b'\0') if x]
    if expected == 'relay' and ('serve' not in args or '--listen=127.0.0.1:28080' not in args or str(OLD / 'data') not in args):
        raise RuntimeError('unexpected old relay command')
    if expected == 'publisher' and ('publish' not in args or PUBLICATION_NAME not in args):
        raise RuntimeError('unexpected old publisher command')
    if sha(p / 'exe') != OLD_SHA:
        raise RuntimeError(f'old {expected} executable digest changed')
    env = dict(os.fsdecode(x).split('=', 1) for x in (p / 'environ').read_bytes().split(b'\0') if b'=' in x)
    if expected == 'publisher' and env.get('OCLIV_PROFILE') != PROFILE_NAME:
        raise RuntimeError('unexpected publisher profile')
    return args, env


def stop(pid):
    os.kill(pid, signal.SIGTERM)
    for _ in range(100):
        if not pathlib.Path(f'/proc/{pid}').exists():
            return
        time.sleep(.1)
    raise RuntimeError(f'process {pid} did not stop')


def start(args, env, name, logdir=None):
    log = open((logdir or NEW) / (name + '.log'), 'ab', buffering=0)
    return subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                            stdout=log, stderr=subprocess.STDOUT, start_new_session=True)


def ready(port, proc):
    for _ in range(150):
        if proc.poll() is not None:
            raise RuntimeError('candidate process exited')
        try:
            with urllib.request.urlopen(f'http://127.0.0.1:{port}/health/ready', timeout=1) as r:
                if r.read() == b'ok':
                    return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(.2)
    raise RuntimeError('relay readiness timed out')


def published_url(log):
    match = re.search(rf'(?m)^\s*(https://{re.escape(CANDIDATE_HOST)}/r/[-_A-Za-z0-9]+/mcp)\s*$', log)
    return match.group(1) if match else None


def find_old(expected):
    matches = []
    for entry in pathlib.Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            args, env = process(int(entry.name), expected)
            matches.append((int(entry.name), args, env))
        except (OSError, RuntimeError, ProcessLookupError):
            continue
    if len(matches) != 1:
        raise RuntimeError(f'expected one matching old {expected} process; found {len(matches)}')
    return matches[0]


def main():
    if os.geteuid() == 0:
        raise SystemExit('handoff must run as the staging account, not root')
    if sys.argv[1:] not in ([], ['--check']):
        raise SystemExit('usage: r31-candidate-handoff.py [--check]')
    configure()
    if NEW.exists() or sha(BIN) != NEW_SHA:
        raise SystemExit('candidate directory already exists or binary digest differs')
    relay_pid, relay_args, relay_env = find_old('relay')
    publisher_pid, pub_args, pub_env = find_old('publisher')
    if sys.argv[1:] == ['--check']:
        print('R31_HANDOFF_PRECHECK_OK')
        return
    NEW.mkdir(mode=0o700)
    stopped_publisher = stopped_relay = False
    new_relay = new_pub = None
    try:
        data = NEW / 'data'
        data.mkdir(mode=0o700)
        home = NEW / 'home'
        profile = home / '.config/ocliv/profiles' / PROFILE_NAME
        profile.parent.mkdir(parents=True, mode=0o700)
        shutil.copytree(pathlib.Path.home() / '.config/ocliv/profiles' / PROFILE_NAME, profile, symlinks=False)
        # The old ephemeral publisher closes its lease on SIGTERM. Its copied
        # local resume records would then request a terminal lease after handoff and
        # the relay correctly rejects that request. Start a fresh staging lease;
        # never remove or modify the old publisher's original records.
        shutil.rmtree(profile / 'leases', ignore_errors=True)
        (profile / 'leases').mkdir(mode=0o700)
        shutil.copy2(OLD / 'data/visitor-hmac.key', data / 'visitor-hmac.key')
        stop(publisher_pid)
        stopped_publisher = True
        stop(relay_pid)
        stopped_relay = True
        src = sqlite3.connect((OLD / "data/ocliv.db").as_uri() + "?mode=ro", uri=True)
        dst = sqlite3.connect(data / 'ocliv.db')
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        os.chmod(data / 'ocliv.db', 0o600)
        new_args = [str(BIN) if i == 0 else str(data) if x == str(OLD / 'data') else x
                    for i, x in enumerate(relay_args)]
        new_relay = start(new_args, relay_env, 'relay')
        ready(28086, new_relay)
        if sha(pathlib.Path('/proc') / str(new_relay.pid) / 'exe') != NEW_SHA:
            raise RuntimeError('running relay digest differs')
        new_env = dict(pub_env, HOME=str(home))
        new_env.pop('XDG_CONFIG_HOME', None)
        new_pub = start([str(BIN)] + pub_args[1:], new_env, 'publisher')
        url = None
        for _ in range(100):
            if new_pub.poll() is not None:
                raise RuntimeError('candidate publisher exited')
            log = (NEW / 'publisher.log').read_text(errors='replace')
            url = published_url(log)
            if url:
                break
            time.sleep(.2)
        if not url or sha(pathlib.Path('/proc') / str(new_pub.pid) / 'exe') != NEW_SHA:
            raise RuntimeError('candidate publisher did not expose a route')
        # Caddy's existing trusted TLS certificate and unchanged path routing.
        result = subprocess.run(['curl', '--noproxy', '*', '--resolve', f'{CANDIDATE_HOST}:443:127.0.0.1',
                                 '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '10', url],
                                text=True, capture_output=True, check=True)
        if result.stdout != '401':
            raise RuntimeError('candidate ingress did not return the expected unauthenticated 401')
        (NEW / 'handoff.json').write_text(json.dumps({'candidate_commit': COMMIT,
            'binary_sha256': NEW_SHA, 'relay_pid': new_relay.pid, 'publisher_pid': new_pub.pid,
            'url': url, 'tls_verified': True, 'unauthenticated_status': 401}, indent=2) + '\n')
        print('CANDIDATE_HANDOFF_READY', url, flush=True)
    except BaseException:
        failure_dir = pathlib.Path(tempfile.mkdtemp(prefix='r31-handoff-failure-', dir=BASE))
        for log in NEW.glob('*.log'):
            shutil.copy2(log, failure_dir / log.name)
        for proc in (new_pub, new_relay):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        if stopped_relay:
            recovered = start(relay_args, relay_env, 'recovery-relay', failure_dir)
            ready(28086, recovered)
        if stopped_publisher:
            recovered_pub = start(pub_args, pub_env, 'recovery-publisher', failure_dir)
            time.sleep(2)
            if recovered_pub.poll() is not None:
                raise RuntimeError('old staging publisher recovery failed')
        shutil.rmtree(NEW)
        print('HANDOFF_FAILURE_LOGS', failure_dir, file=sys.stderr, flush=True)
        raise


if __name__ == '__main__':
    main()
