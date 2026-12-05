#!/usr/bin/env python3
"""Real Chromium cross-origin OAuth consent redirect regression suite.

Exercises actual Chromium CSP3 `form-action` enforcement and HTTP 303 See Other
redirect behavior across two distinct origins against compiled `ocliv` binaries:
  1. Optional baseline reproduction (--baseline-bin, e.g. Release 1011): proves
     Chromium blocks cross-origin redirect under `form-action 'self'`.
  2. Candidate verification (--bin): proves all 10 browser & security assertions:
     - Native operator approval -> cross-origin callback reached via GET
     - Manual pairing fallback -> callback reached via GET, pairing secret never leaked
     - Operator denial -> OAuth error callback reached via GET with state + iss
     - Unregistered redirect URI -> rejected
     - CSP directive-injection attempt -> rejected
     - Alternate registered client origin -> works without hardcoding
     - Native loopback callback -> works in Chromium
     - Consent replay -> rejected
     - Pairing credential at callback -> never present
"""

import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright


def free_port(host="127.0.0.1"):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def wait_http_ok(url, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


class CallbackRecorder:
    def __init__(self, host="127.0.0.1"):
        self.host = host
        self.port = free_port(host)
        self.events = []
        self.lock = threading.Lock()
        recorder = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _record(self):
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path == "/favicon.ico":
                    self.send_response(204)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", "replace") if length > 0 else ""
                qs = urllib.parse.parse_qs(parsed.query)
                with recorder.lock:
                    recorder.events.append({
                        "method": self.command,
                        "path": parsed.path,
                        "raw_path": self.path,
                        "query": {k: v[0] if len(v) == 1 else v for k, v in qs.items()},
                        "headers": dict(self.headers.items()),
                        "body": body,
                    })
                html = b"<!doctype html><html><body><h1 id='cb-ok'>CALLBACK_ARRIVED</h1></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

            def do_GET(self):
                self._record()

            def do_POST(self):
                self._record()

        self.server = http.server.ThreadingHTTPServer((host, self.port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def clear(self):
        with self.lock:
            self.events.clear()

    def snapshot(self):
        with self.lock:
            return list(self.events)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class DummyMCP:
    def __init__(self):
        self.port = free_port("127.0.0.1")

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                method = req.get("method", "")
                rid = req.get("id")
                if rid is None:
                    self.send_response(202)
                    self.end_headers()
                    return
                if method == "initialize":
                    res = {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "browser-test-mcp", "version": "1.0.0"},
                    }
                else:
                    res = {"tools": [{"name": "ping", "description": "ping", "inputSchema": {"type": "object"}}]}
                body = json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class TLSFrontProxy:
    """Minimal HTTPS reverse proxy on 127.0.0.1:<tls_port> forwarding to
    127.0.0.1:<backend_port> with X-Forwarded-Proto: https so Chromium speaks
    real HTTPS to the exact s.IssuerURL origin."""

    def __init__(self, backend_port, work_dir):
        self.backend_port = backend_port
        self.tls_port = free_port("127.0.0.1")
        cert_file = str(Path(work_dir) / "edge.crt")
        key_file = str(Path(work_dir) / "edge.key")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", key_file, "-out", cert_file, "-days", "1",
                "-subj", "/CN=127.0.0.1",
                "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            ],
            check=True, capture_output=True,
        )
        backend = self.backend_port

        class ProxyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _proxy(self):
                import http.client
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else None
                conn = http.client.HTTPConnection("127.0.0.1", backend, timeout=10)
                hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("connection", "keep-alive", "transfer-encoding")}
                hdrs["X-Forwarded-Proto"] = "https"
                hdrs["X-Forwarded-For"] = "127.0.0.1"
                conn.request(self.command, self.path, body=body, headers=hdrs)
                resp = conn.getresponse()
                resp_body = resp.read()
                self.send_response(resp.status, resp.reason)
                for k, v in resp.getheaders():
                    if k.lower() in ("transfer-encoding", "connection", "keep-alive"):
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if resp_body:
                    self.wfile.write(resp_body)
                conn.close()

            def do_GET(self):
                self._proxy()

            def do_POST(self):
                self._proxy()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", self.tls_port), ProxyHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class RelayHarness:
    def __init__(self, binary_path, mcp_port):
        self.binary = str(Path(binary_path).resolve())
        self.work = Path(tempfile.mkdtemp(prefix="ocliv-browser-qual-"))
        self.data_dir = self.work / "relay-data"
        self.home_dir = self.work / "home"
        self.data_dir.mkdir(mode=0o700)
        self.home_dir.mkdir(mode=0o700)
        self.relay_port = free_port("127.0.0.1")
        self.health_port = free_port("127.0.0.1")
        self.tls_proxy = TLSFrontProxy(self.relay_port, self.work)
        self.mcp_port = mcp_port
        self.procs = []
        self.route_id = None
        self.issuer_url = None
        self.route_url = None
        self.env = dict(os.environ)
        self.env["HOME"] = str(self.home_dir)
        self.env["XDG_CONFIG_HOME"] = str(self.home_dir / ".config")

    def start(self):
        relay_log = open(self.work / "relay.log", "wb")
        p_relay = subprocess.Popen(
            [
                self.binary, "relay", "serve",
                f"--listen=127.0.0.1:{self.relay_port}",
                f"--health-listen=127.0.0.1:{self.health_port}",
                f"--data={self.data_dir}",
                "--domain=browser.local",
                "--relay-host=127.0.0.1",
                "--mcp-host=127.0.0.1",
                f"--mcp-port={self.tls_proxy.tls_port}",
            ],
            stdout=relay_log, stderr=subprocess.STDOUT,
        )
        self.procs.append(p_relay)
        if not wait_http_ok(f"http://127.0.0.1:{self.health_port}/health/ready"):
            raise RuntimeError("relay did not become ready:\n" + (self.work / "relay.log").read_text(errors="replace"))

        raw = subprocess.check_output(
            [self.binary, "relay", "issue-enroll", f"--data={self.data_dir}", "--tenant=browser-t"],
            text=True,
        )
        m = re.search(r"([A-Za-z0-9_-]{20,})", raw)
        if not m:
            raise RuntimeError(f"could not parse enroll code from: {raw!r}")
        code = m.group(1)
        subprocess.run(
            [self.binary, "login", "--relay", f"http://127.0.0.1:{self.relay_port}", "--code-file", "-"],
            input=code + "\n", text=True, check=True, env=self.env, capture_output=True,
        )
        pub_log = self.work / "pub.log"
        p_pub = subprocess.Popen(
            [
                self.binary, "mcp", "publish",
                "--local", f"http://127.0.0.1:{self.mcp_port}/mcp",
                "--auth", "ocliv-managed",
                "--name", "browser-svc",
                "--relay", f"http://127.0.0.1:{self.relay_port}",
            ],
            env=self.env, stdout=open(pub_log, "wb"), stderr=subprocess.STDOUT,
        )
        self.procs.append(p_pub)
        deadline = time.time() + 20.0
        while time.time() < deadline:
            txt = pub_log.read_text(errors="replace") if pub_log.exists() else ""
            rm = re.search(r"https?://127\.0\.0\.1:\d+/r/([A-Za-z0-9_-]+)/mcp", txt)
            if rm:
                self.route_id = rm.group(1)
                break
            time.sleep(0.2)
        if not self.route_id:
            raise RuntimeError("publisher did not mint route:\n" + pub_log.read_text(errors="replace"))
        self.route_url = f"https://127.0.0.1:{self.tls_proxy.tls_port}/r/{self.route_id}/mcp"
        self.http_base = f"http://127.0.0.1:{self.relay_port}/r/{self.route_id}"
        self.https_base = f"https://127.0.0.1:{self.tls_proxy.tls_port}/r/{self.route_id}"
        self.issuer_url = f"https://127.0.0.1:{self.tls_proxy.tls_port}/r/{self.route_id}/oauth"
        subprocess.run(
            [
                self.binary, "service", "add", "browser-svc",
                "--local", f"http://127.0.0.1:{self.mcp_port}/mcp",
                "--auth", "ocliv-managed",
                "--relay", f"http://127.0.0.1:{self.relay_port}",
            ],
            env=self.env, check=True, capture_output=True, text=True,
        )

    def register_client(self, name, redirect_uris):
        body = json.dumps({"client_name": name, "redirect_uris": redirect_uris}).encode()
        req = urllib.request.Request(
            f"{self.http_base}/oauth/register",
            data=body,
            headers={"Content-Type": "application/json", "X-Forwarded-Proto": "https"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())

    def decide_challenge(self, challenge, approve=True):
        cmd = [self.binary, "service", "approve", "browser-svc", "--challenge", challenge, "--json"]
        if not approve:
            cmd.append("--deny")
        res = subprocess.run(cmd, env=self.env, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"service approve failed ({res.returncode}): {res.stderr} {res.stdout}")
        return json.loads(res.stdout)

    def issue_pairing_secret(self, client_id):
        out = subprocess.check_output(
            [
                self.binary, "authz", "approve",
                f"--data={self.data_dir}",
                "--client", client_id,
                "--tenant", "browser-t",
                "--route", self.route_id,
                "--legacy-pairing",
            ],
            text=True,
        )
        m = re.search(r"(pair_[A-Za-z0-9_-]+)", out)
        if not m:
            raise RuntimeError(f"could not parse pairing secret from: {out!r}")
        return m.group(1)

    def authorize_url(self, client_id, redirect_uri, state, code_challenge, use_https=True):
        q = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
            "resource": self.route_url,
            "scope": "mcp:tools",
        })
        base = self.https_base if use_https else self.http_base
        return f"{base}/oauth/authorize?{q}"

    def close(self):
        self.tls_proxy.close()
        for p in self.procs:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        shutil.rmtree(self.work, ignore_errors=True)


def pkce_challenge():
    v = secrets.token_urlsafe(32)
    return base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


def add_forwarded_proto_proxy(context, relay_port):
    """Add X-Forwarded-Proto: https to browser requests hitting the loopback relay,
    emulating the trusted Caddy TLS edge while preserving real browser origin & CSP."""
    prefix = f"http://127.0.0.1:{relay_port}/"

    def intercept(route):
        headers = dict(route.request.headers)
        headers["x-forwarded-proto"] = "https"
        route.continue_(headers=headers)

    context.route(prefix + "**", intercept)


def find_chromium_executable():
    for cand in ("/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    cache = Path.home() / ".cache" / "ms-playwright"
    if cache.is_dir():
        for exe in sorted(cache.glob("chromium-*/chrome-linux*/chrome"), reverse=True):
            if exe.is_file() and os.access(exe, os.X_OK):
                return str(exe)
    return None


def run_browser_regression(bin_path, baseline_bin_path=None):
    mcp = DummyMCP()
    # Two distinct callback origins:
    # - Origin B: http://localhost:<portB> (cross-origin relative to http://127.0.0.1:<relay_port>!)
    # - Origin C: http://127.0.0.1:<portC> (distinct port = cross-origin loopback native callback!)
    cb_localhost = CallbackRecorder("127.0.0.1")
    cb_loopback_ip = CallbackRecorder("127.0.0.1")
    results = {}

    try:
        with sync_playwright() as p:
            exe = find_chromium_executable()
            launch_kw = {"headless": True}
            if exe:
                launch_kw["executable_path"] = exe
            browser = p.chromium.launch(**launch_kw)

            # 0. Optional baseline (Release 1011) reproduction: Chromium MUST block cross-origin redirect.
            if baseline_bin_path:
                h_old = RelayHarness(baseline_bin_path, mcp.port)
                try:
                    h_old.start()
                    redirect_b = f"http://localhost:{cb_localhost.port}/cb-1011"
                    st, reg = h_old.register_client("OldClient", [redirect_b])
                    assert st == 201
                    ctx = browser.new_context(ignore_https_errors=True)
                    page = ctx.new_page()
                    all_console = []
                    page.on("console", lambda msg: all_console.append(msg.text))
                    page.add_init_script("window.__cspViolations = []; document.addEventListener('securitypolicyviolation', e => window.__cspViolations.push({directive: e.violatedDirective, blocked: e.blockedURI}));")
                    cb_localhost.clear()
                    page.goto(h_old.authorize_url(reg["client_id"], redirect_b, "st-old-1011", pkce_challenge()), wait_until="domcontentloaded")
                    ch = page.locator('#complete-form input[name="challenge"]').get_attribute("value")
                    h_old.decide_challenge(ch, approve=True)
                    time.sleep(3.5)
                    arrived = cb_localhost.snapshot()
                    dom_viols = page.evaluate("window.__cspViolations || []")
                    assert len(arrived) == 0, f"expected Release 1011 CSP to block callback, but got {arrived}"
                    has_csp_block = any("form-action" in e or "Content Security Policy" in e for e in all_console) or any("form-action" in str(v.get("directive", "")) for v in dom_viols)
                    assert has_csp_block, f"expected Chromium form-action CSP violation, got console={all_console} dom_viols={dom_viols} url={page.url}"
                    results["baseline_1011_blocked_by_csp"] = {
                        "ok": True,
                        "callback_arrived": False,
                        "csp_console": [e[:200] for e in all_console if "form-action" in e or "Content Security Policy" in e][:2],
                        "csp_dom_violations": dom_viols[:2],
                    }
                    ctx.close()
                finally:
                    h_old.close()

            # Candidate (Release 1012 / fixed) verification
            h = RelayHarness(bin_path, mcp.port)
            try:
                h.start()
                redirect_localhost = f"http://localhost:{cb_localhost.port}/oauth/callback"
                redirect_loopback = f"http://127.0.0.1:{cb_loopback_ip.port}/native/cb"
                st1, reg1 = h.register_client("CrossOriginClient", [redirect_localhost])
                assert st1 == 201
                cid1 = reg1["client_id"]
                st2, reg2 = h.register_client("NativeLoopbackClient", [redirect_loopback])
                assert st2 == 201
                cid2 = reg2["client_id"]

                # Case 1: Corrected native approval -> cross-origin callback reached via GET
                ctx = browser.new_context(ignore_https_errors=True)
                page = ctx.new_page()
                csp_errors = []
                page.on("console", lambda msg: csp_errors.append(msg.text) if "Content Security Policy" in msg.text else None)
                cb_localhost.clear()
                page.goto(h.authorize_url(cid1, redirect_localhost, "st-native-ok", pkce_challenge()), wait_until="domcontentloaded")
                ch_ok = page.locator('#complete-form input[name="challenge"]').get_attribute("value")
                h.decide_challenge(ch_ok, approve=True)
                page.wait_for_selector("#cb-ok", timeout=10000)
                ev = cb_localhost.snapshot()
                assert len(ev) == 1, f"expected 1 callback, got {ev}"
                assert ev[0]["method"] == "GET", f"expected GET callback (303), got {ev[0]['method']}"
                assert ev[0]["query"].get("state") == "st-native-ok"
                assert ev[0]["query"].get("iss") == h.issuer_url
                assert ev[0]["query"].get("code"), "missing authorization code"
                assert not csp_errors, f"unexpected CSP violations: {csp_errors}"
                results["corrected_native_approval"] = {"ok": True, "method": ev[0]["method"], "state": ev[0]["query"]["state"]}

                # Case 2: Consent replay -> rejected
                replay_req = urllib.request.Request(
                    f"{h.http_base}/oauth/consent/complete",
                    data=urllib.parse.urlencode({"challenge": ch_ok}).encode(),
                    headers={"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-Proto": "https"},
                    method="POST",
                )
                try:
                    urllib.request.urlopen(replay_req, timeout=5)
                    raise AssertionError("consent replay unexpectedly succeeded")
                except urllib.error.HTTPError as e:
                    assert e.code == 400, f"expected 400 on consent replay, got {e.code}"
                results["consent_replay_rejected"] = {"ok": True, "http_status": 400}

                # Case 3: Manual pairing fallback -> callback reached via GET, pairing secret NEVER present
                pairing_secret = h.issue_pairing_secret(cid1)
                cb_localhost.clear()
                page.goto(h.authorize_url(cid1, redirect_localhost, "st-manual-ok", pkce_challenge()), wait_until="domcontentloaded")
                page.locator("details summary").click()
                page.fill("#pairing_secret", pairing_secret)
                page.locator('details button[type="submit"]').click()
                page.wait_for_selector("#cb-ok", timeout=10000)
                ev_man = cb_localhost.snapshot()
                assert len(ev_man) == 1
                assert ev_man[0]["method"] == "GET", f"expected GET callback after manual POST (303), got {ev_man[0]['method']}"
                assert ev_man[0]["query"].get("state") == "st-manual-ok"
                assert ev_man[0]["query"].get("iss") == h.issuer_url
                assert ev_man[0]["query"].get("code")
                serialized_ev = json.dumps(ev_man[0])
                assert pairing_secret not in serialized_ev, "pairing credential leaked to callback!"
                assert ev_man[0]["body"] == "", f"unexpected non-empty callback body: {ev_man[0]['body']!r}"
                results["manual_pairing_fallback"] = {"ok": True, "method": ev_man[0]["method"], "pairing_secret_absent": True}

                # Case 4: Operator denial -> OAuth error callback reached via GET with state + iss
                cb_localhost.clear()
                page.goto(h.authorize_url(cid1, redirect_localhost, "st-deny-1", pkce_challenge()), wait_until="domcontentloaded")
                ch_deny = page.locator('#complete-form input[name="challenge"]').get_attribute("value")
                h.decide_challenge(ch_deny, approve=False)
                page.wait_for_selector("#cb-ok", timeout=10000)
                ev_deny = cb_localhost.snapshot()
                assert len(ev_deny) == 1
                assert ev_deny[0]["method"] == "GET"
                assert ev_deny[0]["query"].get("error") == "access_denied"
                assert ev_deny[0]["query"].get("state") == "st-deny-1"
                assert ev_deny[0]["query"].get("iss") == h.issuer_url
                results["operator_denial"] = {"ok": True, "method": ev_deny[0]["method"], "error": ev_deny[0]["query"]["error"]}

                # Case 5: Alternate registered client origin + Native loopback callback (distinct port 127.0.0.1:<portC>)
                cb_loopback_ip.clear()
                page.goto(h.authorize_url(cid2, redirect_loopback, "st-loop-ok", pkce_challenge()), wait_until="domcontentloaded")
                ch_loop = page.locator('#complete-form input[name="challenge"]').get_attribute("value")
                h.decide_challenge(ch_loop, approve=True)
                page.wait_for_selector("#cb-ok", timeout=10000)
                ev_loop = cb_loopback_ip.snapshot()
                assert len(ev_loop) == 1 and ev_loop[0]["method"] == "GET"
                assert ev_loop[0]["query"].get("state") == "st-loop-ok"
                assert ev_loop[0]["query"].get("iss") == h.issuer_url
                results["alternate_and_loopback_origin"] = {"ok": True, "method": ev_loop[0]["method"]}

                # Case 6: Unregistered redirect URI -> rejected (400)
                bad_req = urllib.request.Request(
                    h.authorize_url(cid1, f"http://localhost:{cb_localhost.port}/unregistered", "st-bad", pkce_challenge(), use_https=False),
                    headers={"X-Forwarded-Proto": "https"},
                )
                try:
                    urllib.request.urlopen(bad_req, timeout=5)
                    raise AssertionError("unregistered redirect_uri unexpectedly succeeded")
                except urllib.error.HTTPError as e:
                    assert e.code == 400
                results["unregistered_redirect_rejected"] = {"ok": True, "http_status": 400}

                # Case 7: CSP directive-injection attempt in DCR -> rejected (400)
                inj_body = json.dumps({
                    "client_name": "EvilCSP",
                    "redirect_uris": ["https://evil.example.org; script-src 'unsafe-eval'/cb"],
                }).encode()
                inj_req = urllib.request.Request(
                    f"{h.http_base}/oauth/register",
                    data=inj_body,
                    headers={"Content-Type": "application/json", "X-Forwarded-Proto": "https"},
                    method="POST",
                )
                try:
                    urllib.request.urlopen(inj_req, timeout=5)
                    raise AssertionError("CSP injection redirect_uri unexpectedly registered")
                except urllib.error.HTTPError as e:
                    assert e.code == 400
                results["csp_injection_rejected"] = {"ok": True, "http_status": 400}

                ctx.close()
            finally:
                h.close()
            browser.close()
    finally:
        cb_localhost.close()
        cb_loopback_ip.close()
        mcp.close()

    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="Candidate ocliv binary to verify")
    ap.add_argument("--baseline-bin", default="", help="Optional Release 1011 binary to reproduce original CSP failure")
    args = ap.parse_args()
    res = run_browser_regression(args.bin, args.baseline_bin or None)
    print(json.dumps({"ok": True, "browser": "chromium", "results": res}, indent=2))


if __name__ == "__main__":
    main()
