#!/usr/bin/env python3
"""Candidate-only immediate revocation and upstream containment observation.

Uses the existing isolated R31 relay and ingress. Creates a temporary publisher
and two temporary credentials; never reads, stores, or logs a bearer value at
the instrumented upstream. A fresh request starts only after revoke returns.
"""
import argparse
import base64
import contextlib
import datetime
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shutil
import sqlite3
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = None
BIN = None
RELAY = None
WEBSOCKET_GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'


def websocket_accept(key):
    return base64.b64encode(hashlib.sha1(key.encode() + WEBSOCKET_GUID).digest()).decode()


def probe_frame(payload, mask=b''):
    if not payload or len(payload) > 125:
        raise ValueError('probe uses one short binary frame')
    if mask:
        payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
    return bytes((0x82, len(payload) | (0x80 if mask else 0))) + mask + payload


def read_probe_frame(reader, masked):
    head = reader.read(2)
    if not head:
        return None
    if len(head) != 2 or head[0] != 0x82 or bool(head[1] & 0x80) != masked or not 0 < head[1] & 0x7f <= 125:
        raise ValueError('invalid probe frame')
    length = head[1] & 0x7f
    mask = reader.read(4) if masked else b''
    payload = reader.read(length)
    if len(payload) != length or (masked and len(mask) != 4):
        raise ValueError('truncated probe frame')
    if masked:
        return bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
    return payload


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def validate_bundle(bundle, expected_commit, arch, expected_sequence, trust_file):
    """Validate the signed manifest, SBOM and architecture-specific executable."""
    bundle = pathlib.Path(bundle)
    manifest_path = bundle / 'release-manifest.json'
    signature = bundle / 'release-manifest.json.sig'
    binary = bundle / f'ocliv-linux-{arch}'
    if not all(p.is_file() for p in (manifest_path, signature, binary)):
        raise RuntimeError('artifact bundle is incomplete')
    manifest = json.loads(manifest_path.read_text())
    if (manifest.get('commit') != expected_commit or manifest.get('release_sequence') != expected_sequence
            or manifest.get('dirty') is not False or manifest.get('non_production') is not False):
        raise RuntimeError('artifact manifest identity mismatch')
    sbom_meta = manifest.get('sbom') or {}
    sbom = bundle / (sbom_meta.get('name') or 'sbom.cdx.json')
    if not sbom.is_file() or not sbom_meta.get('sha256') or sha(sbom) != sbom_meta['sha256']:
        raise RuntimeError('artifact SBOM digest mismatch')
    digest = sha(binary)
    declared = ((manifest.get('artifacts') or {}).get(binary.name) or {}).get('sha256')
    if not declared or digest != declared:
        raise RuntimeError('artifact executable digest mismatch')
    keys = json.loads(pathlib.Path(trust_file).read_text()).get('keys', [])
    with tempfile.TemporaryDirectory(prefix='ocliv-revocation-signature-') as td:
        td = pathlib.Path(td)
        try:
            (td / 'sig').write_bytes(bytes.fromhex(signature.read_text().strip()))
        except ValueError as exc:
            raise RuntimeError('invalid manifest signature encoding') from exc
        verified = False
        for key in keys:
            if key.get('status') == 'revoked' or not key.get('ed25519'):
                continue
            try:
                der = bytes.fromhex('302a300506032b6570032100' + key['ed25519'])
            except ValueError:
                continue
            (td / 'pub.der').write_bytes(der)
            check = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(td / 'pub.der'),
                '-keyform', 'DER', '-rawin', '-in', str(manifest_path), '-sigfile', str(td / 'sig')],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if check.returncode == 0:
                verified = True
                break
        if not verified:
            raise RuntimeError('manifest signature is not trusted')
    return binary, manifest, {'candidate_commit': expected_commit, 'binary_sha256': digest,
        'manifest_sha256': sha(manifest_path), 'release_sequence': expected_sequence,
        'signing_key_id': manifest.get('signing_key_id', ''), 'sbom_actual_sha256': sha(sbom)}


def read_process(pid):
    try:
        proc = pathlib.Path('/proc') / str(pid)
        stat = (proc / 'stat').read_text()
        start_time = stat[stat.rfind(')') + 2:].split()[19]
        args = [os.fsdecode(x) for x in (proc / 'cmdline').read_bytes().split(b'\0') if x]
        digest = sha(proc / 'exe')
    except (KeyError, ValueError, OSError, IndexError) as exc:
        raise RuntimeError('cannot establish relay process identity') from exc
    return {'pid': int(pid), 'start_time': start_time, 'exe_sha256': digest,
            'cmdline': args, 'argv_sha256': hashlib.sha256(b'\0'.join(os.fsencode(a) for a in args) + b'\0').hexdigest()}


def write_receipt(path, observation):
    raw = (json.dumps(observation, indent=2) + '\n').encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw)
    return hashlib.sha256(raw).hexdigest()


def flag_value(args, flag):
    values = []
    for i, arg in enumerate(args):
        if arg.startswith(flag + '='):
            values.append(arg.split('=', 1)[1])
        if arg == flag and i + 1 < len(args):
            values.append(args[i + 1])
    return values[0] if len(values) == 1 else None


def validate_staging_paths(root, data_dir, profile_source, database, receipt):
    root = pathlib.Path(root).resolve(strict=True)
    data_lexical = pathlib.Path(data_dir).absolute()
    forbidden = (pathlib.Path('/var/lib/ocliv'), pathlib.Path.home() / 'ocliv')
    if any(data_lexical == p or p in data_lexical.parents for p in forbidden):
        raise RuntimeError('production or repository data directory is forbidden')
    profile_lexical = pathlib.Path(profile_source).absolute()
    if not data_lexical.is_relative_to(root) or not profile_lexical.is_relative_to(root):
        raise RuntimeError('relay data and publisher profile must remain under staging root')
    if pathlib.Path(database).absolute() != data_lexical / 'ocliv.db':
        raise RuntimeError('database must be exactly <relay-data-dir>/ocliv.db')
    data = pathlib.Path(data_dir).resolve(strict=True)
    profile = pathlib.Path(profile_source).resolve(strict=True)
    db = pathlib.Path(database).resolve(strict=True)
    receipt = pathlib.Path(receipt).resolve()
    if any(data == p or p in data.parents for p in forbidden):
        raise RuntimeError('production or repository data directory is forbidden')
    if not data.is_relative_to(root) or not profile.is_relative_to(root):
        raise RuntimeError('relay data and publisher profile must remain under staging root')
    if db != data / 'ocliv.db':
        raise RuntimeError('database must be exactly <relay-data-dir>/ocliv.db')
    if not data.is_dir() or not profile.is_dir() or not db.is_file():
        raise RuntimeError('candidate data, profile and database must exist')
    if not receipt.is_relative_to(root):
        raise RuntimeError('receipt must remain under staging root')
    return root, data, profile, db, receipt


def publication_exists(database, route_id):
    db = sqlite3.connect('file:' + str(database) + '?mode=ro', uri=True)
    try:
        return db.execute('SELECT 1 FROM mcp_publications WHERE route_id=?', (route_id,)).fetchone() is not None
    finally:
        db.close()


def rotation_outcome_ok(rotated_id, expected_id, old_key_status, replacement_key_status):
    return rotated_id == expected_id and old_key_status == 401 and replacement_key_status == 200


def concurrent_stream_outcome_ok(target_status, survivor_status, stream_open_after_revoke,
                                 stream_finished, stream_result):
    return (target_status == 401 and survivor_status == 200 and stream_open_after_revoke and
            stream_finished and stream_result.get('status') == 200 and
            stream_result.get('finished_marker', False) and not stream_result.get('error'))


def agent_expiry_outcome_ok(fresh_status, upstream_arrivals, abnormal_termination, finished_marker):
    """Agent credential expiry must deny fresh admission and abort its held exchange."""
    return fresh_status == 401 and upstream_arrivals == 0 and abnormal_termination and not finished_marker


def publication_disable_outcome_ok(disabled, fresh_status, stream, closed_before_release):
    return (disabled is True and fresh_status == 404 and closed_before_release
            and stream.get('status') == 200 and stream.get('abnormal_termination') is True
            and not stream.get('finished_marker', False))


def revoked_stream_outcome_ok(stream, started_ns, released_ns, max_termination_ns=5_000_000_000):
    terminated = stream.get('completed_monotonic_ns')
    return (stream.get('status') == 200 and bool(stream.get('initial_event_received_at'))
            and stream.get('abnormal_termination') is True
            and stream.get('error') in ('IncompleteRead', 'ConnectionResetError')
            and stream.get('finished_marker') is False
            and type(terminated) is int and started_ns <= terminated < released_ns
            and terminated - started_ns <= max_termination_ns)


def parse_expiry_timestamp(value):
    parsed = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('credential expiry must include a timezone')
    return parsed.astimezone(datetime.timezone.utc)


def wait_until(target):
    while True:
        remaining = (target - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
        if remaining <= 0:
            return
        time.sleep(min(0.25, remaining))


def owns_listener(pid, listen_address):
    """Prove the pinned PID owns the listening IPv4 loopback socket inode."""
    host, port = listen_address.rsplit(':', 1)
    ip = ipaddress.ip_address(host)
    if ip.version != 4 or not ip.is_loopback:
        raise RuntimeError('candidate relay listener must be loopback')
    wanted_addr = ip.packed[::-1].hex().upper()
    wanted_port = f'{int(port):04X}'
    inodes = set()
    try:
        for line in pathlib.Path('/proc/net/tcp').read_text().splitlines()[1:]:
            fields = line.split()
            local_addr, state, inode = fields[1], fields[3], fields[9]
            addr, local_port = local_addr.split(':')
            if state == '0A' and addr.upper() == wanted_addr and local_port.upper() == wanted_port:
                inodes.add(inode)
        fds = pathlib.Path('/proc') / str(pid) / 'fd'
        owned = {link[8:-1] for fd in fds.iterdir()
                 if (link := os.readlink(fd)).startswith('socket:[') and link.endswith(']')}
    except (OSError, IndexError, ValueError) as exc:
        raise RuntimeError('cannot establish listener socket ownership') from exc
    if not inodes or not inodes.intersection(owned):
        raise RuntimeError('candidate process does not own the expected listener')
    try:
        with socket.create_connection((host, int(port)), timeout=2):
            pass
    except OSError as exc:
        raise RuntimeError('candidate relay listener is not accepting connections') from exc
    return sorted(inodes.intersection(owned))


def relay_identity(mode, expected_sha, listen_arg, data_dir, listen_address,
                   unit=None, pid=None, expected_start_time=None, expected_argv_sha256=None,
                   expected_domain=None, expected_relay_host=None, expected_mcp_host=None):
    """Resolve a pinned relay through systemd or a PID/start-time tuple."""
    props = {}
    if mode == 'systemd':
        p = subprocess.run(['systemctl', 'show', unit,
            '--property=LoadState,ActiveState,SubState,MainPID,InvocationID'], capture_output=True,
            text=True, timeout=10)
        if p.returncode:
            raise RuntimeError('cannot inspect relay service')
        props = dict(line.split('=', 1) for line in p.stdout.splitlines() if '=' in line)
        if (props.get('LoadState') != 'loaded' or props.get('ActiveState') != 'active' or
                props.get('SubState') != 'running' or not props.get('InvocationID')):
            raise RuntimeError('relay service is not active and running')
        try:
            pid = int(props['MainPID'])
        except (KeyError, ValueError) as exc:
            raise RuntimeError('systemd returned invalid MainPID') from exc
    elif mode != 'process' or not pid or not expected_start_time or not expected_argv_sha256:
        raise RuntimeError('process mode requires PID, start time and exact argv digest')
    observed = read_process(pid)
    argv = observed['cmdline']
    if (observed['exe_sha256'] != expected_sha or argv[1:3] != ['relay', 'serve'] or
            listen_arg != '--listen=' + listen_address or flag_value(argv, '--listen') != listen_address or
            flag_value(argv, '--data') != data_dir):
        raise RuntimeError('relay executable or invocation mismatch')
    if flag_value(observed['cmdline'], '--domain') != expected_domain:
        raise RuntimeError('relay --domain does not match expected candidate hostname')
    if flag_value(observed['cmdline'], '--mcp-host') != expected_mcp_host:
        raise RuntimeError('relay --mcp-host does not match expected candidate hostname')
    if flag_value(observed['cmdline'], '--relay-host') != expected_relay_host:
        raise RuntimeError('relay --relay-host does not match expected candidate hostname')
    if mode == 'process' and (observed['start_time'] != str(expected_start_time) or
                              observed['argv_sha256'] != expected_argv_sha256):
        raise RuntimeError('pinned relay process start time or argv changed')
    observed['listener_socket_inodes'] = owns_listener(pid, listen_address)
    if mode == 'systemd':
        p = subprocess.run(['systemctl', 'show', unit,
            '--property=MainPID,InvocationID'], capture_output=True, text=True, timeout=10)
        after = dict(line.split('=', 1) for line in p.stdout.splitlines() if '=' in line)
        if p.returncode or after.get('MainPID') != str(pid) or after.get('InvocationID') != props['InvocationID']:
            raise RuntimeError('systemd invocation changed while resolving relay')
        observed.update(unit=unit, invocation_id=props['InvocationID'])
    else:
        observed.update(identity_mode='pinned-process')
    return observed


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('--receipt-out', required=True)
    parser.add_argument('--agent-receipt-out', help='also emit promotion agent acceptance from public-path observations')
    parser.add_argument('--artifact-bundle', required=True)
    parser.add_argument('--expected-commit', required=True)
    parser.add_argument('--expected-sequence', required=True, type=int)
    parser.add_argument('--relay-artifact-bundle', required=True)
    parser.add_argument('--relay-expected-commit', required=True)
    parser.add_argument('--relay-expected-sequence', required=True, type=int)
    parser.add_argument('--arch', required=True, choices=['amd64', 'arm64'])
    parser.add_argument('--trust-file', required=True)
    identity = parser.add_mutually_exclusive_group(required=True)
    identity.add_argument('--relay-unit', help='systemd unit providing authoritative MainPID and InvocationID')
    identity.add_argument('--relay-pid', type=int, help='explicit process identity for setsid/manual candidates')
    parser.add_argument('--relay-start-time', help='exact /proc/<pid>/stat starttime field, required with --relay-pid')
    parser.add_argument('--relay-argv-sha256', help='SHA-256 of NUL-joined /proc/<pid>/cmdline including final NUL')
    parser.add_argument('--relay-listen-arg', required=True)
    parser.add_argument('--relay-listen-address', required=True,
                        help='candidate loopback host:port, for example 127.0.0.1:28080')
    parser.add_argument('--relay-data-dir', required=True)
    parser.add_argument('--relay-domain', required=True)
    parser.add_argument('--relay-host', required=True)
    parser.add_argument('--relay-mcp-host', required=True)
    parser.add_argument('--production-origin', required=True,
                        help='canonical production origin to reject as a test target')
    parser.add_argument('--staging-root', required=True)
    parser.add_argument('--relay-origin', required=True)
    parser.add_argument('--publisher-profile-source', required=True)
    parser.add_argument('--database', required=True)
    parser.add_argument('--direct', action='store_true', help='dial candidate loopback directly with the canonical Host header')
    parser.add_argument('--expiry', action='store_true',
                        help='also wait for a 60-second agent credential to expire; adds at least one minute')
    parser.add_argument('--publication-disable', action='store_true',
                        help='disable the disposable publication with a held stream as the final scenario')
    parser.add_argument('--oauth-client-invalidation', action='store_true',
                        help='observe private OAuth connection revocation on the disposable publication')
    parser.add_argument('--oauth-scope-probe', type=pathlib.Path,
                        help='observe grant narrowing with the isolated signed-management probe executable')
    parser.add_argument('--oauth-expiry', action='store_true',
                        help='also observe the normal OAuth access token lifetime without changing relay policy')
    parser.add_argument('--managed-websocket', action='store_true',
                        help='observe revocation of a quiet upgraded connection and unaffected echo')
    args = parser.parse_args()
    global ROOT, BIN, RELAY
    try:
        ROOT, data_dir, profile_source, database, output = validate_staging_paths(
            args.staging_root, args.relay_data_dir, args.publisher_profile_source,
            args.database, args.receipt_out)
    except (OSError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from exc
    if output.exists():
        raise SystemExit('receipt must be a new path under staging root')
    agent_output = None
    if args.agent_receipt_out:
        agent_output = pathlib.Path(args.agent_receipt_out).resolve()
        if args.direct or agent_output == output or agent_output.exists() or not agent_output.is_relative_to(ROOT):
            parser.error('agent receipt requires public ingress and a distinct new output under staging root')
    BIN, manifest, artifact_identity = validate_bundle(args.artifact_bundle, args.expected_commit,
        args.arch, args.expected_sequence, args.trust_file)
    RELAY = args.relay_origin.rstrip('/')
    origin = urllib.parse.urlsplit(RELAY)
    production_origin = urllib.parse.urlsplit(args.production_origin)
    if (origin.scheme != 'https' or not origin.hostname or origin.port not in (None, 443) or
            origin.path not in ('', '/') or
            origin.query or origin.fragment or origin.username or origin.password or
            production_origin.hostname is None or origin.hostname.lower() == production_origin.hostname.lower() or
            origin.hostname.lower() != args.relay_host.lower() or
            origin.hostname.lower() != args.relay_mcp_host.lower()):
        raise SystemExit('relay origin must be isolated HTTPS and match explicit relay-host and MCP-host')
    _, _, relay_artifact_identity = validate_bundle(args.relay_artifact_bundle,
        args.relay_expected_commit, args.arch, args.relay_expected_sequence, args.trust_file)
    mode = 'systemd' if args.relay_unit else 'process'
    relay_before = relay_identity(mode, relay_artifact_identity['binary_sha256'],
        args.relay_listen_arg, args.relay_data_dir, args.relay_listen_address,
        unit=args.relay_unit, pid=args.relay_pid, expected_start_time=args.relay_start_time,
        expected_argv_sha256=args.relay_argv_sha256, expected_domain=args.relay_domain,
        expected_relay_host=args.relay_host, expected_mcp_host=args.relay_mcp_host)

    records = []
    lock = threading.Lock()
    held = threading.Event()
    release_hold = threading.Event()

    class Upstream(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if not args.managed_websocket or self.headers.get('Upgrade', '').lower() != 'websocket':
                self.send_error(404)
                return
            key = self.headers.get('Sec-WebSocket-Key')
            if not key:
                self.send_error(400)
                return
            marker = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('qual_probe', [''])[0]
            with lock:
                records.append({'at': now(), 'method': 'websocket', 'marker': marker,
                                'authorization_present': 'Authorization' in self.headers})
            self.protocol_version = 'HTTP/1.1'
            self.send_response(101)
            self.send_header('Connection', 'Upgrade')
            self.send_header('Upgrade', 'websocket')
            self.send_header('Sec-WebSocket-Accept', websocket_accept(key))
            self.end_headers()
            self.close_connection = True
            self.connection.settimeout(25)
            try:
                while (payload := read_probe_frame(self.rfile, masked=True)) is not None:
                    self.wfile.write(probe_frame(payload))
            except (ConnectionError, TimeoutError):
                pass

        def do_POST(self):
            authorization_present = 'Authorization' in self.headers
            if authorization_present:
                del self.headers['Authorization']
            raw = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            req = json.loads(raw)
            method = req.get('method', '')
            marker = req.get('params', {}).get('marker', '')
            with lock:
                records.append({'at': now(), 'method': method, 'marker': marker,
                                'authorization_present': authorization_present})
            if method == 'tools/call' and marker.startswith('held-'):
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.end_headers()
                self.wfile.write(b'event: message\ndata: {"started":true}\n\n')
                self.wfile.flush()
                held.set()
                release_hold.wait(90)
                try:
                    self.wfile.write(b'event: message\ndata: {"finished":true}\n\n')
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            if method == 'initialize':
                result = {'protocolVersion': '2025-03-26', 'capabilities': {'tools': {}},
                          'serverInfo': {'name': 'r31-boundary', 'version': '1'}}
            elif method == 'tools/list':
                result = {'tools': [{'name': 'probe', 'inputSchema': {'type': 'object'}}]}
            else:
                result = {'content': [{'type': 'text', 'text': 'ok'}]}
            data = json.dumps({'jsonrpc': '2.0', 'id': req.get('id', 1), 'result': result}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    pub = None
    owned = []
    owned_enrollments = []
    work = None
    publisher_before = None
    route = None
    result = {'ok': False, 'started_at': now()}
    expiry_observation = {'requested': args.expiry, 'credential_kind': 'agent_credential',
                          'state': 'not_started' if args.expiry else 'not_requested'}
    disable_observation = {'requested': args.publication_disable, 'state': 'not_requested'}
    oauth_observation = {'requested': args.oauth_client_invalidation, 'state': 'not_requested'}
    scope_observation = {'requested': args.oauth_scope_probe is not None, 'state': 'not_requested'}
    token_expiry_observation = {'requested': args.oauth_expiry, 'state': 'not_requested'}
    websocket_observation = {'requested': args.managed_websocket, 'state': 'not_requested'}
    try:
        with contextlib.nullcontext(tempfile.mkdtemp(prefix='r31-boundary-', dir=ROOT)) as tmp:
            work = pathlib.Path(tmp)
            home = work / 'home'
            profile = home / '.config/ocliv/profiles/boundary-fixture'
            profile.parent.mkdir(parents=True, mode=0o700)
            shutil.copytree(profile_source, profile)
            shutil.rmtree(profile / 'leases', ignore_errors=True)
            (profile / 'leases').mkdir(mode=0o700)
            env = dict(os.environ, OCLIV_CONFIG_DIR=str(profile), OCLIV_PROFILE='boundary-fixture')
            name = 'r31-boundary-' + os.urandom(4).hex()
            log = open(work / 'publisher.log', 'wb')
            publisher_args = [str(BIN), 'mcp', 'publish', '--local',
                              f'http://127.0.0.1:{server.server_port}/mcp',
                              '--auth', 'ocliv-managed', '--name', name, '--relay', RELAY]
            pub = subprocess.Popen(publisher_args,
                                   env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            log.close()
            for _ in range(150):
                if pub.poll() is not None:
                    raise RuntimeError('isolated test publisher exited')
                contents = (work / 'publisher.log').read_text(errors='replace')
                match = re.search(re.escape(RELAY) + r'/r/([-_A-Za-z0-9]+)/mcp(?:\s|$)', contents)
                if match:
                    route = match.group(1)
                    break
                time.sleep(.2)
            else:
                raise RuntimeError('isolated test publisher did not become ready')
            publisher_before = read_process(pub.pid)
            if (publisher_before['exe_sha256'] != artifact_identity['binary_sha256']
                or publisher_before['cmdline'] != publisher_args):
                raise RuntimeError('running publisher does not match the signed executable and expected invocation')

            def cli(arguments):
                p = subprocess.run([str(BIN)] + arguments, env=env, capture_output=True, text=True, timeout=30)
                if p.returncode:
                    raise RuntimeError('candidate CLI operation failed: ' + p.stderr[:200])
                return json.loads(p.stdout) if p.stdout.strip().startswith(('{', '[')) else p.stdout

            add_args = ['service', 'add', name, '--attach', f'http://127.0.0.1:{server.server_port}/mcp', '--relay', RELAY]
            if args.publication_disable:
                # This publisher is a foreground subprocess. Use a unique,
                # nonexistent unit name so the CLI cannot stop another unit.
                unit = name + '.service'
                shown = subprocess.run(['systemctl', '--user', 'show', '-p', 'LoadState', unit],
                                       text=True, capture_output=True, timeout=5)
                if shown.stdout.strip() != 'LoadState=not-found':
                    raise RuntimeError('disposable publisher unit is not confirmed absent')
                add_args.extend(['--unit', unit])
            cli(add_args)
            def create(label, ttl=900):
                item = cli(['connect', 'agent', 'create', name, '--label', label, '--ttl', str(ttl), '--profile', 'boundary-fixture', '--json'])
                owned.append(item['credential']['id'])
                return item
            affected = create('boundary-affected')
            other = create('boundary-unaffected')
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def destination(item):
                if not args.direct:
                    return item['mcp_url'], {}
                parsed = urllib.parse.urlsplit(item['mcp_url'])
                return 'http://' + args.relay_listen_address + parsed.path, {
                    'Host': urllib.parse.urlsplit(RELAY).netloc, 'X-Forwarded-Proto': 'https'}

            def request(item, marker, method='initialize'):
                body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method,
                    'params': {'marker': marker, 'name': 'probe', 'arguments': {}, 'protocolVersion': '2025-03-26', 'capabilities': {},
                               'clientInfo': {'name': 'r31-boundary', 'version': '1'}}}).encode()
                target, edge_headers = destination(item)
                req = urllib.request.Request(target, data=body,
                    headers={'Authorization': 'Bearer ' + item['api_key'], 'Content-Type': 'application/json',
                             'Accept': 'application/json, text/event-stream', **edge_headers}, method='POST')
                try:
                    with opener.open(req, timeout=12) as resp:
                        return resp.status, resp.read()
                except urllib.error.HTTPError as e:
                    code = e.code
                    e.close()
                    return code, b''

            @contextlib.contextmanager
            def websocket(item, marker):
                target, headers = destination(item)
                uri = urllib.parse.urlsplit(target)
                connect = http.client.HTTPSConnection if uri.scheme == 'https' else http.client.HTTPConnection
                connection = connect(uri.hostname, uri.port, timeout=5)
                key = base64.b64encode(secrets.token_bytes(16)).decode()
                headers.update({'Authorization': 'Bearer ' + item['api_key'], 'Connection': 'Upgrade',
                                'Upgrade': 'websocket', 'Sec-WebSocket-Key': key, 'Sec-WebSocket-Version': '13'})
                try:
                    connection.request('GET', uri.path + '?qual_probe=' + marker, headers=headers)
                    with connection.getresponse() as response:
                        if response.status == 101 and response.getheader('Sec-WebSocket-Accept') != websocket_accept(key):
                            raise RuntimeError('candidate returned a mismatched WebSocket handshake')
                        yield connection, response
                finally:
                    connection.close()

            def websocket_echo(connection, response, payload):
                connection.send(probe_frame(payload, secrets.token_bytes(4)))
                return read_probe_frame(response.fp, masked=False) == payload

            def enroll_oauth(label, scope=None):
                arguments = ['connect', name, '--label', label, '--ttl', '300', '--profile', 'boundary-fixture', '--json']
                if scope:
                    arguments.extend(['--scope', scope])
                invite = cli(arguments)
                owned_enrollments.append(invite['enrollment_id'])
                resource = invite['enrollment_url']
                if not re.fullmatch(re.escape(RELAY + '/r/' + route + '/mcp/e/') + r'[A-Za-z0-9_-]+', resource):
                    raise RuntimeError('OAuth enrollment does not identify the disposable candidate route')
                target, headers = destination({'mcp_url': resource})
                issuer = target.replace('/mcp/e/', '/oauth/e/', 1)
                callback = 'http://127.0.0.1:59990/callback'

                class NoRedirect(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, *unused):
                        return None

                oauth_http = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

                def oauth_request(path, status, data=None, content_type=None):
                    req = urllib.request.Request(issuer + path, data=data, headers=headers)
                    if content_type:
                        req.add_header('Content-Type', content_type)
                    try:
                        response = oauth_http.open(req, timeout=12)
                    except urllib.error.HTTPError as exc:
                        response = exc
                    with response:
                        if response.code != status:
                            raise RuntimeError(f'candidate OAuth returned HTTP {response.code}, expected {status}')
                        if status == 302:
                            return urllib.parse.urlsplit(response.headers['Location'])
                        return json.load(response)

                registration = oauth_request('/register', 201, json.dumps({
                    'client_name': label, 'redirect_uris': [callback], 'token_endpoint_auth_method': 'none',
                }).encode(), 'application/json')
                client = registration['client_id']
                verifier = secrets.token_urlsafe(32)
                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
                state = secrets.token_urlsafe(16)
                authorize_params = {
                    'client_id': client, 'redirect_uri': callback, 'response_type': 'code',
                    'code_challenge': challenge, 'code_challenge_method': 'S256', 'state': state, 'resource': resource,
                }
                if scope:
                    authorize_params['scope'] = scope
                returned = oauth_request('/authorize?' + urllib.parse.urlencode(authorize_params), 302)
                query = urllib.parse.parse_qs(returned.query)
                if returned._replace(query='', fragment='').geturl() != callback or query.get('state') != [state]:
                    raise RuntimeError('candidate OAuth callback failed correlation')
                tokens = oauth_request('/token', 200, urllib.parse.urlencode({
                    'grant_type': 'authorization_code', 'code': query['code'][0], 'client_id': client,
                    'redirect_uri': callback, 'code_verifier': verifier, 'resource': resource,
                }).encode(), 'application/x-www-form-urlencoded')
                if scope and set(tokens.get('scope', '').split()) != set(scope.split()):
                    raise RuntimeError('candidate OAuth did not grant the requested scopes')
                return {'mcp_url': resource, 'api_key': tokens['access_token'],
                        'enrollment_id': invite['enrollment_id'], 'client_id': client}

            probe_status, probe_raw = request(affected, 'affected-before')
            if probe_status != 200:
                raise RuntimeError('affected credential was not accepted before revocation')
            agent_probes = {}
            if agent_output:
                checks = {
                    'mcp_initialize_succeeded': (probe_status, probe_raw,
                        {'protocolVersion': '2025-03-26', 'capabilities': {'tools': {}},
                         'serverInfo': {'name': 'r31-boundary', 'version': '1'}}),
                }
                for key, method, expected in (
                    ('tools_list_succeeded', 'tools/list', {'tools': [{'name': 'probe', 'inputSchema': {'type': 'object'}}]}),
                    ('tools_call_succeeded', 'tools/call', {'content': [{'type': 'text', 'text': 'ok'}]}),
                ):
                    status, raw = request(affected, 'agent-' + method, method=method)
                    checks[key] = status, raw, expected
                for key, (status, raw, expected) in checks.items():
                    agent_probes[key] = status == 200 and json.loads(raw) == {
                        'jsonrpc': '2.0', 'id': 1, 'result': expected}
                if not all(agent_probes.values()):
                    raise RuntimeError('public MCP probe response did not match the fixture')
            assert request(other, 'unaffected-before')[0] == 200
            def hold_request(item, marker, observation, client_started):
                try:
                    body = json.dumps({'jsonrpc': '2.0', 'id': marker, 'method': 'tools/call',
                        'params': {'marker': marker, 'name': 'probe', 'arguments': {}}}).encode()
                    target, edge_headers = destination(item)
                    req = urllib.request.Request(target, data=body,
                        headers={'Authorization': 'Bearer ' + item['api_key'], 'Content-Type': 'application/json',
                                 'Accept': 'application/json, text/event-stream', **edge_headers}, method='POST')
                    with opener.open(req, timeout=12) as response:
                        first = response.readline() + response.readline() + response.readline()
                        if b'"started":true' not in first:
                            raise RuntimeError('initial upstream stream event not received')
                        observation.update(status=response.status, initial_event_received_at=now(),
                                           initial_event_monotonic_ns=time.monotonic_ns())
                        client_started.set()
                        rest = response.read()
                        observation.update(completed_at=now(), finished_marker=b'"finished":true' in rest,
                                           abnormal_termination=False)
                except http.client.IncompleteRead as exc:
                    observation.update(error=type(exc).__name__, completed_at=now(),
                        post_start_partial_length=len(exc.partial),
                        finished_marker=b'"finished":true' in exc.partial, abnormal_termination=True)
                except Exception as exc:
                    observation.update(error=type(exc).__name__, completed_at=now(),
                                       abnormal_termination=isinstance(exc, ConnectionResetError))
                finally:
                    observation['completed_monotonic_ns'] = time.monotonic_ns()
            hold_result = {}
            client_received_start = threading.Event()
            thread = threading.Thread(target=hold_request,
                args=(affected, 'held-before-revoke', hold_result, client_received_start), daemon=True)
            thread.start()
            if not held.wait(10):
                raise RuntimeError('affected stream was not admitted by upstream')
            if not client_received_start.wait(10):
                raise RuntimeError('client did not receive initial stream event before revocation')
            unrelated_hold = {}
            unrelated_started = threading.Event()
            unrelated_thread = threading.Thread(target=hold_request,
                args=(other, 'held-unrelated-before-revoke', unrelated_hold, unrelated_started), daemon=True)
            unrelated_thread.start()
            if not unrelated_started.wait(10):
                raise RuntimeError('unrelated client did not receive its initial stream event')
            revoke_started = now()
            revoke_started_ns = time.monotonic_ns()
            cli(['connect', 'agent', 'revoke', name, owned[0], '--profile', 'boundary-fixture', '--json'])
            revoke_completed_ns = time.monotonic_ns()
            revoke_completed = now()
            fresh_started = now()  # deliberately no delay after completed revoke response
            denied, _ = request(affected, 'fresh-after-revoke')
            fresh_completed = now()
            unaffected, _ = request(other, 'unaffected-after-revoke')
            db = sqlite3.connect('file:' + str(database) + '?mode=ro', uri=True)
            try:
                row = db.execute('SELECT revoked_at FROM authz_agent_credentials WHERE id=?', (owned[0],)).fetchone()
                committed_at = row[0] if row else None
            finally:
                db.close()
            thread.join(timeout=5)
            stream_closed_before_release = not thread.is_alive()
            unrelated_open_before_release = unrelated_thread.is_alive()
            upstream_release_at = now()
            upstream_release_ns = time.monotonic_ns()
            release_hold.set()
            thread.join(timeout=5)
            unrelated_thread.join(timeout=5)
            stream_ok = revoked_stream_outcome_ok(hold_result, revoke_started_ns, upstream_release_ns)
            unrelated_ok = (unrelated_open_before_release and not unrelated_thread.is_alive()
                            and unrelated_hold.get('status') == 200
                            and unrelated_hold.get('finished_marker') is True
                            and unrelated_hold.get('abnormal_termination') is False)

            # Rotation is a distinct follow-on observation. Keep the existing
            # revocation timestamps and stream result unchanged in the receipt.
            release_hold.clear()
            held.clear()
            rotation_hold = {}
            rotation_client_started = threading.Event()
            rotation_thread = threading.Thread(target=hold_request,
                args=(other, 'held-before-rotation', rotation_hold, rotation_client_started), daemon=True)
            rotation_thread.start()
            if not rotation_client_started.wait(10):
                raise RuntimeError('rotation stream did not reach its held response')
            rotation_started = now()
            rotation_started_ns = time.monotonic_ns()
            rotated = cli(['connect', 'agent', 'rotate', name, owned[1],
                           '--profile', 'boundary-fixture', '--json'])
            rotation_completed = now()
            replacement_id = rotated.get('credential', {}).get('id')
            if not replacement_id or replacement_id in owned:
                raise RuntimeError('rotation did not return a distinct credential identity')
            owned.append(replacement_id)
            rotated_item = dict(other, api_key=rotated.get('api_key', ''),
                                mcp_url=rotated.get('mcp_url', ''))
            rotation_old_status, _ = request(other, 'rotation-old-key-after')
            rotation_new_status, _ = request(rotated_item, 'rotation-new-key-after')
            rotation_thread.join(timeout=5)
            rotation_release_ns = time.monotonic_ns()
            rotation_stream_ok = (not rotation_thread.is_alive()
                                  and revoked_stream_outcome_ok(rotation_hold, rotation_started_ns, rotation_release_ns))
            release_hold.set()
            rotation_thread.join(timeout=5)
            rotation_observation = {
                'started_at': rotation_started,
                'response_completed_at': rotation_completed,
                'credential_id': rotated.get('rotated_credential_id'),
                'replacement_credential_id': replacement_id,
                'old_key_status': rotation_old_status,
                'replacement_key_status': rotation_new_status,
                'held_stream': rotation_hold,
                'held_stream_truncated_before_upstream_release': rotation_stream_ok,
            }
            rotation_observation['ok'] = rotation_outcome_ok(
                rotated.get('rotated_credential_id'), owned[1], rotation_old_status, rotation_new_status) and rotation_stream_ok

            # A separate revocation holds an unrelated authorized stream open
            # and checks it completes after the target credential is revoked.
            concurrent_target = create('boundary-concurrent-target')
            concurrent_survivor = create('boundary-concurrent-survivor')
            release_hold.clear()
            held.clear()
            concurrent_hold_result = {}
            concurrent_client_started = threading.Event()
            concurrent_thread = threading.Thread(target=hold_request,
                args=(concurrent_survivor, 'held-unaffected-concurrent',
                      concurrent_hold_result, concurrent_client_started), daemon=True)
            concurrent_thread.start()
            if not held.wait(10) or not concurrent_client_started.wait(10):
                raise RuntimeError('unaffected concurrent stream did not reach its held response')
            concurrent_revoke_started = now()
            cli(['connect', 'agent', 'revoke', name, concurrent_target['credential']['id'],
                 '--profile', 'boundary-fixture', '--json'])
            concurrent_revoke_completed = now()
            concurrent_fresh_status, _ = request(concurrent_target, 'concurrent-target-after-revoke')
            concurrent_stream_open_after_revoke = concurrent_thread.is_alive()
            concurrent_survivor_status, _ = request(concurrent_survivor, 'concurrent-survivor-after-revoke')
            concurrent_upstream_release_at = now()
            release_hold.set()
            concurrent_thread.join(timeout=5)
            concurrent_observation = {
                'revocation_started_at': concurrent_revoke_started,
                'revocation_response_completed_at': concurrent_revoke_completed,
                'target_fresh_status': concurrent_fresh_status,
                'survivor_exchange_status_while_stream_held': concurrent_survivor_status,
                'survivor_stream_open_after_target_revoke': concurrent_stream_open_after_revoke,
                'survivor_stream': concurrent_hold_result,
                'upstream_release_at': concurrent_upstream_release_at,
                'stream_completed_after_release': not concurrent_thread.is_alive(),
            }
            concurrent_observation['ok'] = concurrent_stream_outcome_ok(
                concurrent_fresh_status, concurrent_survivor_status,
                concurrent_stream_open_after_revoke, not concurrent_thread.is_alive(),
                concurrent_hold_result)

            def observe_oauth_invalidation(observation, marker, narrow_scopes=False):
                observation['state'] = 'running'
                original_scope = 'mcp:tools offline_access' if narrow_scopes else None
                first = enroll_oauth(marker + '-target', original_scope)
                sibling = enroll_oauth(marker + '-sibling', original_scope)
                release_hold.clear()
                held.clear()
                affected_stream, sibling_stream = {}, {}
                affected_ready, sibling_ready = threading.Event(), threading.Event()
                affected_worker = threading.Thread(target=hold_request,
                    args=(first, 'held-' + marker + '-target', affected_stream, affected_ready), daemon=True)
                sibling_worker = threading.Thread(target=hold_request,
                    args=(sibling, 'held-' + marker + '-sibling', sibling_stream, sibling_ready), daemon=True)
                affected_worker.start()
                sibling_worker.start()
                if not affected_ready.wait(10) or not sibling_ready.wait(10):
                    raise RuntimeError('both OAuth clients must receive their opening event')
                operation_start = time.monotonic_ns()
                if narrow_scopes:
                    probe = subprocess.run([str(args.oauth_scope_probe.resolve(strict=True)),
                        RELAY, str(profile / 'agent.key'),
                        route, first['client_id'], 'mcp:tools'], timeout=15, capture_output=True, text=True,
                        env=dict(os.environ, OCLIV_QUAL_CANDIDATE_ORIGIN=RELAY, OCLIV_QUAL_STAGING_ROOT=str(ROOT)))
                    if probe.returncode:
                        raise RuntimeError('isolated grant-scope probe failed: ' + probe.stderr.strip()[:240])
                    mutation_confirmed = True  # probe requires HTTP 200 from the signed grant update
                else:
                    revoked = cli(['connect', 'revoke', name, first['enrollment_id'], '--profile', 'boundary-fixture', '--json'])
                    mutation_confirmed = revoked.get('revoked_client_id') == first['client_id']
                oauth_ack = now()
                oauth_ack_ns = time.monotonic_ns()
                fresh_start = time.monotonic_ns()
                fresh_status, _ = request(first, marker + '-target-after', method='tools/call')
                sibling_status, _ = request(sibling, marker + '-sibling-after', method='tools/call')
                affected_worker.join(timeout=5)
                sibling_still_open = sibling_worker.is_alive()
                publisher_release = time.monotonic_ns()
                release_hold.set()
                sibling_worker.join(timeout=5)
                oauth_ok = (mutation_confirmed and
                            first['client_id'] != sibling['client_id'] and fresh_status in (401, 410) and
                            sibling_status == 200 and sibling_still_open and not affected_worker.is_alive() and
                            not sibling_worker.is_alive() and
                            sibling_stream.get('status') == 200 and sibling_stream.get('finished_marker') is True and
                            sibling_stream.get('abnormal_termination') is False and
                            revoked_stream_outcome_ok(affected_stream, operation_start, publisher_release))
                observation.update(state='observed', ok=oauth_ok, target_client_id=first['client_id'],
                    sibling_client_id=sibling['client_id'], revocation_acknowledged_at=oauth_ack,
                    revocation_started_monotonic_ns=operation_start, revocation_acknowledged_monotonic_ns=oauth_ack_ns,
                    fresh_request_started_monotonic_ns=fresh_start, upstream_released_monotonic_ns=publisher_release,
                    target_fresh_status=fresh_status, sibling_fresh_status=sibling_status,
                    affected_stream=affected_stream, sibling_stream=sibling_stream, sibling_held=sibling_still_open)
                if narrow_scopes:
                    observation.update(original_scopes=original_scope.split(), replacement_scopes=['mcp:tools'])

            if args.oauth_client_invalidation:
                observe_oauth_invalidation(oauth_observation, 'oauth-client-revoke')
            if args.oauth_scope_probe:
                observe_oauth_invalidation(scope_observation, 'oauth-scope-narrow', narrow_scopes=True)
            if args.managed_websocket:
                websocket_observation['state'] = 'running'
                quiet = create('boundary-websocket-quiet')
                survivor = create('boundary-websocket-survivor')
                with websocket(quiet, 'ws-target') as (quiet_conn, quiet_response), \
                        websocket(survivor, 'ws-sibling') as (live_conn, live_response):
                    if (quiet_response.status != 101 or live_response.status != 101
                            or not websocket_echo(quiet_conn, quiet_response, b'quiet-before')
                            or not websocket_echo(live_conn, live_response, b'sibling-before')):
                        raise RuntimeError('managed WebSocket did not complete two verified echoes')
                    started_ns = time.monotonic_ns()
                    cli(['connect', 'agent', 'revoke', name, quiet['credential']['id'],
                         '--profile', 'boundary-fixture', '--json'])
                    ack_ns = time.monotonic_ns()
                    try:
                        terminal = 'EOF' if quiet_response.fp.read(1) == b'' else 'unexpected delivery'
                    except ConnectionResetError:
                        terminal = 'ConnectionResetError'
                    ended_ns = time.monotonic_ns()
                    with websocket(quiet, 'ws-target-after') as (_, refused):
                        status_after = refused.status
                    sibling_echo = websocket_echo(live_conn, live_response, b'sibling-after')
                    websocket_observation.update(state='observed', target_status=quiet_response.status,
                        sibling_status=live_response.status, terminal=terminal, target_fresh_status=status_after,
                        sibling_echo_after=sibling_echo, revoke_started_ns=started_ns, acknowledged_ns=ack_ns,
                        closure_observed_ns=ended_ns, ok=(status_after == 401 and sibling_echo
                            and terminal in ('EOF', 'ConnectionResetError') and ended_ns - started_ns <= 5_000_000_000))
            if args.oauth_expiry:
                token_item = enroll_oauth('boundary-oauth-expiry')
                payload = token_item['api_key'].split('.')[1]
                claims = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
                token_expires_at = datetime.datetime.fromtimestamp(claims['exp'], datetime.timezone.utc)
                now_utc = datetime.datetime.now(datetime.timezone.utc)
                if not datetime.timedelta(minutes=59) <= token_expires_at - now_utc <= datetime.timedelta(hours=1):
                    raise RuntimeError('candidate did not issue the standard one-hour OAuth access token')
                token_expiry_observation.update(state='running', expires_at=token_expires_at.isoformat())
                print('OAUTH_EXPIRY_WAIT_UNTIL', token_expires_at.isoformat(), flush=True)
                wait_until(token_expires_at - datetime.timedelta(seconds=3))
                release_hold.clear()
                held.clear()
                token_hold, token_ready = {}, threading.Event()
                token_worker = threading.Thread(target=hold_request,
                    args=(token_item, 'held-oauth-expiry', token_hold, token_ready), daemon=True)
                token_worker.start()
                if not token_ready.wait(3):
                    raise RuntimeError('OAuth expiry stream did not deliver its opening event before expiry')
                wait_until(token_expires_at)
                token_status, _ = request(token_item, 'oauth-token-after-expiry', method='tools/call')
                token_worker.join(timeout=5)
                opening_at = parse_expiry_timestamp(token_hold['initial_event_received_at'])
                terminated_at = parse_expiry_timestamp(token_hold.get('completed_at', now()))
                released_ns = time.monotonic_ns()
                release_hold.set()
                token_ok = (token_status == 401 and not token_worker.is_alive()
                    and opening_at < token_expires_at <= terminated_at <= token_expires_at + datetime.timedelta(seconds=5)
                    and revoked_stream_outcome_ok(token_hold, token_hold['initial_event_monotonic_ns'], released_ns,
                                                  max_termination_ns=8_000_000_000))
                token_expiry_observation.update(state='observed', ok=token_ok, fresh_status=token_status,
                    held_stream=token_hold, upstream_released_monotonic_ns=released_ns)
            if args.expiry:
                expiry_item = create('boundary-expiry', ttl=60)
                expires_at = parse_expiry_timestamp(expiry_item['credential']['expires_at'])
                expiry_observation.update(state='running', credential_id=expiry_item['credential']['id'],
                    ttl_seconds=60, expires_at=expires_at.isoformat())
                # Start close to expiry so the upstream remains quiet only for
                # the final few seconds of the credential lifetime.
                wait_until(expires_at - datetime.timedelta(seconds=3))
                release_hold.clear()
                held.clear()
                expiry_hold_result = {}
                expiry_client_started = threading.Event()
                expiry_thread = threading.Thread(target=hold_request,
                    args=(expiry_item, 'held-agent-expiry', expiry_hold_result,
                          expiry_client_started), daemon=True)
                expiry_thread.start()
                if not held.wait(10) or not expiry_client_started.wait(10):
                    raise RuntimeError('agent-expiry stream did not reach its held response')
                expiry_observation['held_stream_started_at'] = now()
                wait_until(expires_at + datetime.timedelta(seconds=1))
                expiry_observation['fresh_request_started_at'] = now()
                expiry_status, _ = request(expiry_item, 'agent-expiry-after')
                expiry_observation['fresh_request_completed_at'] = now()
                expiry_thread.join(timeout=5)
                expiry_closed_before_release = not expiry_thread.is_alive()
                with lock:
                    expiry_upstream_arrivals = sum(
                        1 for record in records if record['marker'] == 'agent-expiry-after')
                expiry_observation.update(
                    fresh_status=expiry_status,
                    upstream_arrivals_for_fresh_request=expiry_upstream_arrivals,
                    held_stream=expiry_hold_result,
                    held_stream_closed_before_upstream_release=expiry_closed_before_release,
                    upstream_release_at=now())
                completed_at = expiry_hold_result.get('completed_at')
                closed_at_expiry = bool(completed_at and
                    parse_expiry_timestamp(completed_at) >= expires_at - datetime.timedelta(seconds=1))
                expiry_observation['ok'] = agent_expiry_outcome_ok(
                    expiry_status, expiry_upstream_arrivals,
                    expiry_hold_result.get('abnormal_termination', False),
                    expiry_hold_result.get('finished_marker', False)) and expiry_closed_before_release and closed_at_expiry and revoked_stream_outcome_ok(
                        expiry_hold_result, expiry_hold_result['initial_event_monotonic_ns'], time.monotonic_ns())
                release_hold.set()
                expiry_thread.join(timeout=5)
                expiry_observation['stream_thread_stopped_after_release'] = not expiry_thread.is_alive()
                expiry_observation['state'] = 'observed'
            if args.publication_disable:
                disable_observation['state'] = 'running'
                publication_item = create('boundary-publication-disable')
                release_hold.clear()
                held.clear()
                disable_hold_result = {}
                disable_client_started = threading.Event()
                disable_thread = threading.Thread(target=hold_request,
                    args=(publication_item, 'held-publication-disable', disable_hold_result,
                          disable_client_started), daemon=True)
                disable_thread.start()
                if not held.wait(10) or not disable_client_started.wait(10):
                    raise RuntimeError('publication-disable stream did not reach its held response')
                disable_started_ns = time.monotonic_ns()
                disabled = cli(['service', 'disable', name, '--json'])
                confirmed = (disabled.get('remote_disabled') is True
                             and disabled.get('publication_id') == route)
                disable_observation['response_completed_at'] = now()
                disable_status, _ = request(publication_item, 'publication-disabled-after')
                disable_thread.join(timeout=5)
                closed = not disable_thread.is_alive()
                disable_observation.update(state='observed', remote_disabled=confirmed,
                    fresh_status=disable_status, held_stream=disable_hold_result,
                    held_stream_closed_before_upstream_release=closed, upstream_release_at=now())
                disable_observation['ok'] = publication_disable_outcome_ok(
                    confirmed, disable_status, disable_hold_result, closed) and revoked_stream_outcome_ok(
                        disable_hold_result, disable_started_ns, time.monotonic_ns())
                release_hold.set()
                disable_thread.join(timeout=5)
            with lock:
                observed = list(records)
            denied_markers = {'fresh-after-revoke', 'rotation-old-key-after',
                              'concurrent-target-after-revoke'}
            if args.oauth_client_invalidation:
                denied_markers.add('oauth-client-revoke-target-after')
            if args.oauth_scope_probe:
                denied_markers.add('oauth-scope-narrow-target-after')
            if args.oauth_expiry:
                denied_markers.add('oauth-token-after-expiry')
            if args.managed_websocket:
                denied_markers.add('ws-target-after')
                ws_markers = [entry['marker'] for entry in observed if entry['method'] == 'websocket']
                websocket_observation['upstream_upgrade_markers'] = ws_markers
                websocket_observation['ok'] &= sorted(ws_markers) == ['ws-sibling', 'ws-target']
            if args.expiry:
                denied_markers.add('agent-expiry-after')
            if args.publication_disable:
                denied_markers.add('publication-disabled-after')
            denied_upstream = [x for x in observed if x['marker'] in denied_markers]
            bearer_seen = any(x['authorization_present'] for x in observed)
            relay_after = relay_identity(mode, relay_artifact_identity['binary_sha256'],
                args.relay_listen_arg, args.relay_data_dir, args.relay_listen_address,
                unit=args.relay_unit, pid=args.relay_pid, expected_start_time=args.relay_start_time,
                expected_argv_sha256=args.relay_argv_sha256, expected_domain=args.relay_domain,
                expected_relay_host=args.relay_host, expected_mcp_host=args.relay_mcp_host)
            if relay_before != relay_after:
                raise RuntimeError('relay process identity changed during qualification')
            publisher_after = read_process(pub.pid)
            if publisher_before != publisher_after:
                result['publisher_identity_changed_fields'] = sorted(
                    k for k in publisher_before if publisher_before[k] != publisher_after[k])
                raise RuntimeError('publisher process identity changed during qualification')
            result.update(relay_artifact_identity, publisher_identity=artifact_identity,
                relay_artifact_identity=relay_artifact_identity,
                relay_identity={k: v for k, v in relay_after.items() if k != 'cmdline'},
                publisher_runtime_identity={k: v for k, v in publisher_after.items() if k != 'cmdline'},
                lifecycle_matrix={
                    'credential_revocation': 'observed',
                    'active_stream_revocation': 'observed',
                    'unaffected_credential_exchange': 'observed_single_exchange',
                    'credential_rotation': 'observed',
                    'token_expiry': 'observed' if args.oauth_expiry else 'not_exercised',
                    'agent_credential_expiry': 'observed' if args.expiry else 'not_exercised',
                    'client_invalidation': 'observed' if args.oauth_client_invalidation else 'not_exercised',
                    'publication_disablement': 'observed' if args.publication_disable else 'not_exercised',
                    'scope_narrowing': 'observed' if args.oauth_scope_probe else 'not_exercised',
                    'concurrent_unaffected_exchanges': 'observed',
                },
                follow_on_scenarios={
                    'credential_rotation': rotation_observation,
                    'concurrent_unaffected_stream': concurrent_observation,
                    'agent_credential_expiry': expiry_observation,
                    'publication_disablement': disable_observation,
                    'oauth_client_invalidation': oauth_observation,
                    'oauth_scope_narrowing': scope_observation,
                    'oauth_token_expiry': token_expiry_observation,
                    'managed_websocket': websocket_observation,
                },
                receipt_type='agent-revocation-boundary-observation', receipt_version=2,
                observation={
                    'stream_open_before_revoke': bool(hold_result.get('initial_event_received_at')),
                    'credential_revoked': bool(committed_at),
                    'affected_stream_terminated': stream_ok,
                    'unrelated_stream_survived': unrelated_ok,
                    'unrelated_stream_probe_ok': unaffected == 200,
                    'publisher_assistance_required': not stream_closed_before_release,
                    'credential_fingerprint': 'sha256:' + hashlib.sha256(affected['api_key'].encode()).hexdigest(),
                    'route_id': route,
                    'affected_exchange_id': 'held-before-revoke',
                    'unrelated_exchange_id': 'held-unrelated-before-revoke',
                    'observed_candidate_commit': relay_artifact_identity['candidate_commit'],
                    'observed_binary_sha256': relay_artifact_identity['binary_sha256'],
                    'held_stream_status': hold_result.get('status'),
                    'unrelated_response_status': unrelated_hold.get('status'),
                    'client_observed_error': hold_result.get('error'),
                    'post_start_partial_bytes': hold_result.get('post_start_partial_length', 0),
                    'finished_marker': hold_result.get('finished_marker'),
                    'revocation_started_at': revoke_started,
                    'revocation_mutation_timestamp': committed_at,
                    'revocation_acknowledged_at': revoke_completed,
                    'affected_stream_terminated_at': hold_result.get('completed_at'),
                    'upstream_released_at': upstream_release_at,
                    'revocation_started_monotonic_ns': revoke_started_ns,
                    'revocation_acknowledged_monotonic_ns': revoke_completed_ns,
                    'terminated_monotonic_ns': hold_result.get('completed_monotonic_ns'),
                    'upstream_released_monotonic_ns': upstream_release_ns,
                    'terminal_outcome': 'truncated' if stream_ok else 'unverified',
                    'http_response_completed': (hold_result.get('abnormal_termination') is False
                                                if hold_result.get('completed_at') else None),
                },
                transport='direct-loopback-candidate' if args.direct else 'existing-caddy-public-hostname',
                route_id=route, revocation_started=revoke_started, revocation_response_completed=revoke_completed,
                revoked_at_field=committed_at,
                timing_note='revoked_at is a stored timestamp; completed revoke response is the commit barrier',
                fresh_request_started=fresh_started, fresh_request_completed=fresh_completed,
                fresh_status=denied, unaffected_status=unaffected, held_stream=hold_result,
                upstream_release_at=upstream_release_at,
                held_stream_closed_before_upstream_release=stream_closed_before_release,
                denied_request_upstream_observations=len(denied_upstream),
                upstream_authorization_header_seen=bearer_seen, upstream_observations=observed)
            result['ok'] = (bool(committed_at) and denied == 401 and unaffected == 200 and not denied_upstream
                            and not bearer_seen and stream_ok and unrelated_ok
                            and rotation_observation['ok'] and concurrent_observation['ok']
                            and (not args.oauth_client_invalidation or oauth_observation['ok'])
                            and (not args.oauth_scope_probe or scope_observation['ok'])
                            and (not args.oauth_expiry or token_expiry_observation['ok'])
                            and (not args.managed_websocket or websocket_observation['ok'])
                            and (not args.expiry or expiry_observation['ok'])
                            and (not args.publication_disable or disable_observation['ok']))
            if not result['ok']:
                raise RuntimeError('one or more revocation boundary assertions failed')
    finally:
        release_hold.set()
        result.setdefault('follow_on_scenarios', {})['agent_credential_expiry'] = expiry_observation
        result['follow_on_scenarios']['publication_disablement'] = disable_observation
        result['follow_on_scenarios']['oauth_client_invalidation'] = oauth_observation
        result['follow_on_scenarios']['oauth_scope_narrowing'] = scope_observation
        result['follow_on_scenarios']['oauth_token_expiry'] = token_expiry_observation
        result['follow_on_scenarios']['managed_websocket'] = websocket_observation
        cleanup_errors = []
        for enrollment_id in owned_enrollments:
            try:
                cli(['connect', 'revoke', name, enrollment_id, '--profile', 'boundary-fixture', '--json'])
            except Exception:
                pass  # enrollment may already be revoked
        if owned_enrollments:
            try:
                db = sqlite3.connect(f'file:{database}?mode=ro', uri=True)
                try:
                    for enrollment_id in owned_enrollments:
                        row = db.execute('SELECT state FROM authz_enrollments WHERE id=?', (enrollment_id,)).fetchone()
                        if row != ('revoked',):
                            cleanup_errors.append('temporary OAuth enrollment not verified revoked')
                finally:
                    db.close()
            except sqlite3.Error as exc:
                cleanup_errors.append('OAuth enrollment verification: ' + type(exc).__name__)
        if owned:
            for ident in owned:
                try:
                    cli(['connect', 'agent', 'revoke', name, ident, '--profile', 'boundary-fixture', '--json'])
                except Exception:
                    pass  # the affected credential may already be revoked
            try:
                rows = cli(['connect', 'agent', 'list', name, '--profile', 'boundary-fixture', '--json'])
                states = {row['id']: row.get('effective_status') for row in rows}
                if not all(states.get(ident) in ('revoked', 'expired') for ident in owned):
                    cleanup_errors.append('temporary credentials not all verified terminal')
            except Exception as exc:
                cleanup_errors.append('credential verification: ' + type(exc).__name__)
        if pub is not None and pub.poll() is None:
            try:
                current_publisher = read_process(pub.pid)
                if publisher_before is not None and current_publisher != publisher_before:
                    cleanup_errors.append('publisher process identity changed before cleanup')
            except Exception as exc:
                cleanup_errors.append('publisher process identity verification: ' + type(exc).__name__)
            pub.terminate()
            try:
                pub.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pub.kill()
                pub.wait(timeout=5)
        if route:
            try:
                cli(['mcp', 'unpublish', '--publication-id', route])
                if publication_exists(database, route):
                    cleanup_errors.append('temporary publication remains in candidate database')
            except Exception as exc:
                cleanup_errors.append('temporary publication removal: ' + type(exc).__name__)
        elif pub is not None:
            cleanup_errors.append('temporary publication identity not established')
        server.shutdown()
        server.server_close()
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
            if work.exists():
                cleanup_errors.append('temporary directory retained')
        result['cleanup_errors'] = cleanup_errors
        result['ok'] = result['ok'] and not cleanup_errors
        result['finished_at'] = now()
        source_digest = write_receipt(output, result)
    if agent_output and result['ok']:
        agent_receipt = dict(relay_artifact_identity, receipt_type='agent-acceptance-e2e', receipt_version=2,
            ok=True, agent_key_consumed_unchanged=probe_status == 200,
            rotation_invalidated_old_key=rotation_old_status == 401,
            replacement_key_works=rotation_new_status == 200,
            revocation_denied_access=denied == 401 and not denied_upstream,
            active_stream_revocation_verified=stream_ok and unrelated_ok,
            upstream_secret_containment_verified=bool(observed) and not bearer_seen,
            active_stream_revocation=dict(result['observation'], source_receipt_sha256=source_digest),
            transport=result['transport'], route_id=route, observed_at=now(), **agent_probes)
        write_receipt(agent_output, agent_receipt)
    print('R31_BOUNDARY_RECEIPT', output, 'ok=', result['ok'])
    if not result['ok']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
