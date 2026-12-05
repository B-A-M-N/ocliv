/** Ocliv-native management adapter: talks Ocliv's actual signed Ed25519
 * management protocol (ocliv-mgmt-v1), not the assumed Bearer/JSON
 * control API. Publisher-side only: the agent private key never leaves
 * this host; nothing here is exposed to visitors or the public edge.
 *
 * Relay contract (see internal/relay/relay_mgmt_routes.go,
 * internal/agent/agent_ws.go MgmtMessage):
 *   GET  /v1/agent/mcp-routes        key-scoped publication list (JSON)
 *   DELETE /v1/agent/mcp-routes/{id}  exact publication removal (JSON)
 * Headers: X-Ocliv-Key, X-Ocliv-TS (RFC3339), X-Ocliv-Nonce (base64,
 * required for mutations), X-Ocliv-Sig (base64 ed25519 over
 * "ocliv-mgmt-v1\n{key}\n{METHOD}\n{path}\n{unix}\n{nonce}").
 * No new relay authentication scheme is invented here.
 *
 * Publication `state` is durable publication state only
 * (active = verified binding, pending = unverified, revoked =
 * tombstoned). It is NEVER tunnel liveness: an active publication
 * with an offline lease admits nothing.
 */
import { createPrivateKey, createPublicKey, sign, randomBytes, createHash } from 'node:crypto';
import { readSecureFileSync } from './secure-file.mjs';

export class NativeError extends Error {
  constructor(code, message, diagnostics = null) { super(message); this.code = code; this.diagnostics = diagnostics; }
}

function required(name, env) {
  const v = (env[name] ?? '').trim();
  if (!v) throw new NativeError('INVALID_CONFIG', `Missing ${name}: the native adapter fails closed`);
  return v;
}

/** Load and validate the native adapter config. Key file must be a
 * 0600 base64 32-byte seed — the exact format `ocliv login` writes. */
export function loadNativeConfig(env = process.env) {
  const relayRaw = required('OCLIV_RELAY_URL', env);
  let relay;
  try { relay = new URL(relayRaw); } catch { throw new NativeError('INVALID_CONFIG', 'OCLIV_RELAY_URL must be a valid URL'); }
  if (relay.protocol !== 'https:' || relay.username || relay.password || relay.pathname !== '/' || relay.search || relay.hash) {
    throw new NativeError('INVALID_CONFIG', 'OCLIV_RELAY_URL must be a bare https origin (no path, query, or credentials)');
  }
  const keyFile = required('OCLIV_AGENT_KEY_FILE', env);
  let keyContent;
  try {
    keyContent = readSecureFileSync(keyFile, { maxBytes: 256, label: 'Agent key file' }).content;
  } catch (err) {
    throw new NativeError('INVALID_CONFIG', err?.message || `Agent key file unreadable: ${keyFile}`);
  }
  const seed = Buffer.from(keyContent.trim(), 'base64');
  if (seed.length !== 32) throw new NativeError('INVALID_CONFIG', 'Agent key is corrupt (want 32-byte base64 seed)');
  // Wire key IDs carry the "key-" prefix (cli loadKey: "key-" + ID()).
  // Always derive the canonical key ID from the loaded Ed25519 seed and
  // reject any OCLIV_AGENT_KEY_ID override that disagrees with it.
  const derivedKeyID = deriveKeyID(seed);
  let keyID = (env.OCLIV_AGENT_KEY_ID ?? '').trim();
  if (keyID.startsWith('key-')) keyID = keyID.slice(4);
  if (keyID === '') {
    keyID = derivedKeyID;
  } else {
    if (!/^[0-9a-f]{16}$/.test(keyID)) throw new NativeError('INVALID_CONFIG', 'OCLIV_AGENT_KEY_ID must be 16 lowercase hex chars (optional key- prefix allowed)');
    if (keyID !== derivedKeyID) {
      throw new NativeError('INVALID_CONFIG', `OCLIV_AGENT_KEY_ID (key-${keyID}) does not match loaded agent key (key-${derivedKeyID})`);
    }
  }
  // Exact trusted-issuer allowlist for verification egress. The issuer named
  // by upstream metadata rarely shares the publication host (e.g. an Auth0
  // tenant); same-host issuers need no configuration, anything else must
  // match this list byte-for-byte (compare against the discovery `issuer`).
  const trustedIssuers = (env.OCLIV_TRUSTED_ISSUERS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  for (const iss of trustedIssuers) {
    if (!iss.startsWith('https://')) throw new NativeError('INVALID_CONFIG', 'OCLIV_TRUSTED_ISSUERS entries must be https URLs');
  }
  return { relay: relay.origin, keyFile, seed, keyID: 'key-' + keyID, trustedIssuers };
}

export function deriveKeyID(seed) {
  const pub = createPublicKey(privateKeyFromSeed(seed)).export({ format: 'der', type: 'spki' });
  // SPKI DER ends with the 32-byte raw public key for Ed25519.
  const raw = pub.subarray(pub.length - 32);
  return createHash('sha256').update(raw).digest('hex').slice(0, 16);
}

function privateKeyFromSeed(seed) {
  // Build PKCS#8 DER around the raw seed (1.3.101.112 curve OID).
  const seedDer = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed),
  ]);
  return createPrivateKey({ key: seedDer, format: 'der', type: 'pkcs8' });
}

export function publicKeyFromSeed(seed) {
  const pub = createPublicKey(privateKeyFromSeed(seed)).export({ format: 'der', type: 'spki' });
  return Buffer.from(pub.subarray(pub.length - 32));
}

/** Sign one management request. Returns the four X-Ocliv-* headers. */
export function signMgmt(seed, keyID, method, path, now = new Date()) {
  const ts = now.toISOString(); // RFC3339 with ms: valid RFC3339Nano
  const nonce = randomBytes(16).toString('base64');
  const msg = `ocliv-mgmt-v1\n${keyID}\n${method}\n${path}\n${Math.floor(now.getTime() / 1000)}\n${nonce}`;
  const sig = sign(null, Buffer.from(msg), privateKeyFromSeed(seed)).toString('base64');
  return { 'X-Ocliv-Key': keyID, 'X-Ocliv-TS': ts, 'X-Ocliv-Nonce': nonce, 'X-Ocliv-Sig': sig };
}

const ROUTE_ID = /^[A-Za-z0-9_-]{3,64}$/;

/** RFC 9728 placement: insert the well-known suffix after the authority,
 * before the resource path. */
export function wellKnown(resourceUrl, suffix) {
  const u = new URL(resourceUrl);
  return `${u.origin}${suffix}${u.pathname}`;
}

/** SSRF pinning for verification egress, split by trust domain:
 * - the PUBLIC endpoint (tool calls, resource metadata) stays on the
 *   publication's own HTTPS origin (tool calls use publicUrl directly);
 * - the ISSUER and its endpoints may live on a different host, but only an
 *   explicitly allowlisted one. Same-host issuers need no configuration;
 *   anything else must exactly match OCLIV_TRUSTED_ISSUERS, and every
 *   endpoint must stay inside the issuer origin (plus no-redirect fetches).
 * A malicious or compromised MCP server still cannot turn verify into a
 * scanner or credential-forwarder for unlisted third parties. */
export function checkTrustedIssuer(publicUrl, issuerRaw, trustedIssuers = []) {
  let base, issuer;
  try { base = new URL(publicUrl); issuer = new URL(issuerRaw); } catch {
    throw new NativeError('ISSUER_MISSING', 'Authorization server is not a parseable URL');
  }
  if (issuer.protocol !== 'https:') throw new NativeError('ISSUER_UNTRUSTED', 'Authorization server must be an https URL');
  if (issuer.host === base.host) return issuer.toString();
  if (trustedIssuers.includes(issuer.toString())) return issuer.toString();
  throw new NativeError('ISSUER_UNTRUSTED', 'Authorization server is not allowlisted (set OCLIV_TRUSTED_ISSUERS)');
}

/** Issuer-scoped endpoint check. String-prefix matching alone is unsafe
 * (https://login.example.com.evil.invalid startswith the trusted issuer
 * but is a different host), so parse and require the exact same origin
 * first. The legacy within-issuer path scope is preserved on top: an
 * endpoint on the same host but outside the issuer path is still
 * rejected. */
export function assertIssuerScoped(issuerUrl, endpointRaw, ep) {
  let issuer, endpoint;
  try { issuer = new URL(issuerUrl); } catch {
    throw new NativeError('AS_ENDPOINT', `AS issuer unparseable: ${issuerUrl}`);
  }
  try { endpoint = new URL(endpointRaw); } catch {
    throw new NativeError('AS_ENDPOINT', `AS metadata endpoint unparseable: ${ep}`);
  }
  for (const [u, what] of [[issuer, 'issuer'], [endpoint, 'endpoint']]) {
    if (u.protocol !== 'https:') throw new NativeError('AS_ENDPOINT', `AS ${what} not https: ${ep}`);
    if (u.username || u.password) throw new NativeError('AS_ENDPOINT', `AS ${what} carries userinfo: ${ep}`);
    if (u.hash) throw new NativeError('AS_ENDPOINT', `AS ${what} carries a fragment: ${ep}`);
  }
  if (endpoint.origin !== issuer.origin) {
    throw new NativeError('AS_ENDPOINT', `AS metadata endpoint outside issuer origin: ${ep}`);
  }
  const base = issuer.pathname;
  const path = endpoint.pathname;
  const within = base === '/' || path === base || path.startsWith(base.endsWith('/') ? base : base + '/');
  if (!within) {
    throw new NativeError('AS_ENDPOINT', `AS metadata endpoint outside issuer scope: ${ep}`);
  }
  return endpoint.toString();
}

/** Decode a JWT payload without verifying: binding check only. The
 * upstream resource server enforces the signature; the verifier only
 * decides whether this credential may be presented for a given
 * resource. Returns the payload object, or null when the token is not
 * a well-formed JWT. */
export function decodeJwtPayload(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return payload && typeof payload === 'object' ? payload : null;
  } catch { return null; }
}

/** A verification credential is usable for exactly one publication: a
 * JWT whose aud names this publication's public resource URL (string
 * or array membership). Anything else — opaque token, foreign aud,
 * malformed JWT — means no resource-bound credential is available for
 * this publication and no authenticated request may be made with it. */
export function tokenBoundToResource(token, resourceUrl) {
  const payload = decodeJwtPayload(token);
  if (!payload) return false;
  if (typeof payload.aud === 'string') return payload.aud === resourceUrl;
  if (Array.isArray(payload.aud)) return payload.aud.includes(resourceUrl);
  return false;
}

/** Streaming size bound: bytes are accumulated only up to cap+1, then
 * the stream is cancelled — an over-cap chunked body is never fully
 * buffered. Stalled streams are bounded by the fetch-level
 * AbortSignal.timeout at each call site, which rejects the read. */
export async function readCappedBody(response, what, cap = 65536, code = 'DISCOVERY_TOO_LARGE') {
  const announced = Number(response.headers?.get?.('content-length'));
  if (Number.isFinite(announced) && announced > cap) {
    throw new NativeError(code, `${what} exceeds size bound`);
  }
  if (!response.body || typeof response.body.getReader !== 'function') {
    const text = await response.text();
    if (text.length > cap) throw new NativeError(code, `${what} exceeds size bound`);
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > cap) {
      try { await reader.cancel(); } catch { /* best effort: the cap already held */ }
      throw new NativeError(code, `${what} exceeds size bound`);
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return new TextDecoder().decode(buf);
}

/** Bounded metadata read: reject oversized discovery documents before
 * parsing (64 KiB cap, checked via header when present and while
 * streaming when absent). */
export async function readCappedJson(response, what, cap = 65536) {
  const text = await readCappedBody(response, what, cap);
  try { return JSON.parse(text); } catch { throw new NativeError('DISCOVERY_MALFORMED', `${what} is not JSON`); }
}

async function readMcpRpc(response, expectedID, method) {
  const type = (response.headers?.get?.('content-type') ?? '').split(';', 1)[0].trim().toLowerCase();
  const raw = await readCappedBody(response, `${method} response`);
  let docs;
  if (type === 'application/json') {
    try { docs = [JSON.parse(raw)]; } catch { throw new NativeError('MCP_CONTRACT', `${method}: response is not JSON`); }
  } else if (type === 'text/event-stream') {
    docs = [];
    for (const event of raw.split(/\r?\n\r?\n/)) {
      const data = event.split(/\r?\n/).filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trimStart()).join('\n');
      if (!data || data === '[DONE]') continue;
      try { docs.push(JSON.parse(data)); } catch { throw new NativeError('MCP_CONTRACT', `${method}: SSE event is not JSON`); }
    }
  } else {
    throw new NativeError('MCP_CONTRACT', `${method}: unsupported response content type`);
  }
  const doc = docs.find((item) => item && item.id === expectedID);
  if (!doc) throw new NativeError('MCP_CONTRACT', `${method}: response has no matching JSON-RPC id`);
  return doc;
}

function cleanPublication(p) {
  if (!p || typeof p !== 'object') throw new NativeError('UPSTREAM_CONTRACT', 'Invalid publication record from relay');
  const id = p.route_id;
  if (typeof id !== 'string' || !ROUTE_ID.test(id)) throw new NativeError('UPSTREAM_CONTRACT', 'Invalid route_id from relay');
  if (!Object.hasOwn(p, 'url')) {
    throw new NativeError('RELAY_UPGRADE_REQUIRED', 'Relay publication inventory lacks canonical URL and admission diagnostics');
  }
  // The relay supplies the canonical URL, including a configured
  // nonstandard ingress port. Never reconstruct it from the control host.
  const host = p.external_host;
  if (typeof host !== 'string' || !/^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/.test(host)) {
    throw new NativeError('UPSTREAM_CONTRACT', 'Invalid external_host from relay');
  }
  let publicUrl = null;
  if (typeof p.url === 'string' && p.url !== '') {
    let route;
    try { route = new URL(p.url); } catch { throw new NativeError('UPSTREAM_CONTRACT', 'Invalid canonical publication URL from relay'); }
    if (route.protocol !== 'https:' || route.username || route.password || route.search || route.hash ||
        route.pathname !== `/r/${id}/mcp` || route.hostname !== host.toLowerCase()) {
      throw new NativeError('UPSTREAM_CONTRACT', 'Canonical publication URL does not match its route identity');
    }
    publicUrl = route.toString();
  } else if (p.host_binding !== 'MISMATCH' && p.admission_reason !== 'PUBLICATION_NOT_FOUND') {
    throw new NativeError('UPSTREAM_CONTRACT', 'Relay omitted a URL without reporting a host mismatch');
  }
  let state = 'unknown';
  if (p.publication_state === 'VERIFIED') state = 'active';
  else if (p.publication_state === 'PENDING') state = 'pending';
  else if (p.publication_state === 'REVOKED') state = 'revoked';
  else if (p.publication_state === 'MISSING') state = 'missing';
  return {
    id,
    label: typeof p.pub_name === 'string' ? p.pub_name.slice(0, 120) : '',
    profile: typeof p.profile === 'string' ? p.profile.slice(0, 48) : 'unknown',
    state, // durable publication state, NOT tunnel liveness
    publicationState: typeof p.publication_state === 'string' ? p.publication_state : 'UNKNOWN',
    leaseState: typeof p.lease_state === 'string' ? p.lease_state.slice(0, 32) : null,
    sessionLive: typeof p.session_live === 'boolean' ? p.session_live : null,
    hostBinding: typeof p.host_binding === 'string' ? p.host_binding : 'UNKNOWN',
    admission: typeof p.admission === 'string' ? p.admission : 'UNKNOWN',
    admissionReason: typeof p.admission_reason === 'string' ? p.admission_reason : 'UNKNOWN',
    publicUrl,
    leaseId: typeof p.lease_id === 'string' ? p.lease_id : null,
  };
}

function legacyPublicationDiagnostic(p) {
  const id = typeof p?.route_id === 'string' && ROUTE_ID.test(p.route_id) ? p.route_id : null;
  const state = p?.revoked_at != null ? 'REVOKED' : p?.verified_at != null ? 'VERIFIED' : 'UNKNOWN';
  return {
    id,
    label: typeof p?.pub_name === 'string' ? p.pub_name.slice(0, 120) : '',
    profile: typeof p?.profile === 'string' ? p.profile.slice(0, 48) : 'unknown',
    publicationState: state,
    leaseState: typeof p?.lease_state === 'string' ? p.lease_state.slice(0, 32) : null,
    sessionLive: typeof p?.session_live === 'boolean' ? p.session_live : null,
    hostBinding: typeof p?.host_binding === 'string' ? p.host_binding : 'UNKNOWN',
    admission: 'UNKNOWN',
    admissionReason: 'RELAY_UPGRADE_REQUIRED',
    publicUrl: null,
  };
}

/** The only relay paths this adapter may sign for. The agent key stays
 * publisher-side, but even a confused caller cannot turn it into a
 * lease-close, rebind, or enrollment signature. */
export function assertMgmtPath(path) {
  if (path === '/v1/agent/mcp-routes' ||
      /^\/v1\/agent\/mcp-routes\/[A-Za-z0-9_-]{3,64}$/.test(path)) return path;
  throw new NativeError('INVALID_PATH', 'Refusing to sign outside the publication management API');
}

export class NativeOclivClient {
  constructor(config, fetchImpl = fetch) { this.c = config; this.fetch = fetchImpl; }

  async request(method, path) {
    assertMgmtPath(path);
    const headers = signMgmt(this.c.seed, this.c.keyID, method, path);
    headers.accept = 'application/json';
    let response;
    try {
      response = await this.fetch(this.c.relay + path, {
        method, redirect: 'manual', signal: AbortSignal.timeout(8000), headers,
      });
    } catch (e) {
      if (e instanceof NativeError) throw e;
      throw new NativeError('UPSTREAM_UNAVAILABLE', 'Relay management endpoint is unreachable');
    }
    if (response.status >= 300 && response.status < 400) throw new NativeError('UPSTREAM_REDIRECT', 'Relay redirected unexpectedly');
    if (response.status === 405 && method === 'GET' && path !== '/v1/agent/mcp-routes') {
      throw new NativeError('RELAY_UPGRADE_REQUIRED', 'Relay does not support authenticated publication diagnostics');
    }
    if (response.status === 401 || response.status === 403) throw new NativeError('UPSTREAM_AUTH', 'Relay rejected the agent key (revoked, suspended, or unknown)');
    if (!response.ok) throw new NativeError('UPSTREAM_FAILURE', `Relay management returned HTTP ${response.status}`);
    const text = await readCappedBody(response, 'Relay management response', 262144, 'UPSTREAM_CONTRACT');
    try { return JSON.parse(text); } catch { throw new NativeError('UPSTREAM_CONTRACT', 'Expected JSON from relay management'); }
  }

  /** List every publication owned by this agent key. */
  async list() {
    const body = await this.request('GET', '/v1/agent/mcp-routes');
    if (!body || !Array.isArray(body.publications)) throw new NativeError('UPSTREAM_CONTRACT', 'Expected {publications:[...]} from relay');
    if (body.publications.some((p) => !p || typeof p !== 'object' || typeof p.route_id !== 'string' || !ROUTE_ID.test(p.route_id))) {
      throw new NativeError('UPSTREAM_CONTRACT', 'Invalid publication identity in relay inventory');
    }
    const requiredDiagnostics = ['url', 'publication_state', 'lease_state', 'session_live', 'host_binding', 'admission', 'admission_reason'];
    if (body.publications.some((p) => requiredDiagnostics.some((field) => !Object.hasOwn(p, field)))) {
      throw new NativeError(
        'RELAY_UPGRADE_REQUIRED',
        'Relay needs an upgrade to report canonical URLs and authenticated admission diagnostics',
        body.publications.slice(0, 1000).map(legacyPublicationDiagnostic),
      );
    }
    return body.publications.map((p) => cleanPublication(p));
  }

  /** Get one publication by exact route ID with authenticated admission state. */
  async get(id) {
    if (!ROUTE_ID.test(id)) throw new NativeError('INVALID_ID', 'Unknown publication id');
    const publications = await this.list();
    const publication = publications.find((p) => p.id === id);
    if (!publication) throw new NativeError('NOT_FOUND', 'Publication not found in this publisher identity');
    return publication;
  }

  /** Read-only status: relay reachability + durable publication states.
   * Never reports tunnel liveness. */
  async status() {
    let relayReachable = false;
    try {
      const r = await this.fetch(this.c.relay + '/v1/agent/challenge', { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(8000) });
      relayReachable = r.status !== 0; // any HTTP answer proves reachability
    } catch { relayReachable = false; }
    let publications = [];
    let listError = null;
    let listDiagnostics = null;
    try { publications = await this.list(); } catch (e) {
      listError = e.code || 'LIST_FAILED';
      listDiagnostics = Array.isArray(e.diagnostics) ? e.diagnostics : null;
    }
    const byState = {};
    for (const p of publications) byState[p.state] = (byState[p.state] || 0) + 1;
    return { relay: this.c.relay, relayReachable, publications: byState, listError, listDiagnostics };
  }

  /** Verify a publication's public OAuth+MCP surface with the real
   * handshake, never a static assumption:
   *  1. protected-resource metadata: resource must equal the public URL,
   *     authorization_servers must name exactly one issuer;
   *  2. authorization-server metadata: issuer match, S256 advertised;
   *  3. dynamic client registration (proves the token endpoint lives);
   *  4. unauthenticated tools/list must 401 (never anonymous);
   *  5. with a provisioned access token (OCLIV_VERIFY_TOKEN) whose aud
   *     names this publication's public URL: initialize + tools/list
   *     must succeed.
   * Without a token — or with one not bound to this publication's
   * resource — the result is discovery-verified with user-consent
   * still required — reported as OAUTH_REQUIRED, never as verified,
   * and no authenticated request is made (an unbound credential is
   * never forwarded to a foreign upstream).
   * NOTE: there is deliberately no publish() here. Publishing needs a
   * live local publisher lifecycle, not a management call. */
  async verifyPublication(id, { verifyToken } = {}) {
    const pub = await this.get(id);
    const fail = (code, message, detail = {}) => ({ id, publicUrl: pub.publicUrl, verified: false, code, message, ...detail });
    const metaUrl = wellKnown(pub.publicUrl, '/.well-known/oauth-protected-resource');
    let prm;
    try {
      const r = await this.fetch(metaUrl, { redirect: 'manual', signal: AbortSignal.timeout(8000) });
      if (!r.ok) return fail('DISCOVERY_HTTP', `Resource metadata answered HTTP ${r.status}`);
      prm = await readCappedJson(r, 'Resource metadata');
    } catch (e) {
      if (e instanceof NativeError) return fail(e.code, e.message);
      return fail('DISCOVERY_UNREACHABLE', 'Resource metadata unreachable');
    }
    if (!prm || prm.resource !== pub.publicUrl) return fail('RESOURCE_MISMATCH', 'Upstream advertises a different resource than the published route');
    if (!Array.isArray(prm.authorization_servers) || prm.authorization_servers.length !== 1 || typeof prm.authorization_servers[0] !== 'string') {
      return fail('ISSUER_MISSING', 'Resource metadata names no usable authorization server');
    }
    const issuerRaw = prm.authorization_servers[0];
    let issuer;
    try { issuer = checkTrustedIssuer(pub.publicUrl, issuerRaw, this.c.trustedIssuers); } catch (e) { return fail(e.code || 'ISSUER_UNTRUSTED', e.message); }
    let asm;
    try {
      const r = await this.fetch(wellKnown(issuer, '/.well-known/oauth-authorization-server'), { redirect: 'manual', signal: AbortSignal.timeout(8000) });
      if (!r.ok) return fail('AS_HTTP', `AS metadata answered HTTP ${r.status}`);
      asm = await readCappedJson(r, 'AS metadata');
    } catch (e) {
      if (e instanceof NativeError) return fail(e.code, e.message);
      return fail('AS_UNREACHABLE', 'Authorization-server metadata unreachable');
    }
    if (!asm || asm.issuer !== issuer) return fail('ISSUER_MISMATCH', 'AS metadata issuer does not match the advertised server');
    if (!Array.isArray(asm.code_challenge_methods_supported) || !asm.code_challenge_methods_supported.includes('S256')) {
      return fail('PKCE_UNSUPPORTED', 'AS metadata does not advertise S256');
    }
    for (const ep of ['authorization_endpoint', 'token_endpoint']) {
      if (typeof asm[ep] !== 'string') return fail('AS_ENDPOINT', `AS metadata endpoint missing: ${ep}`);
      try { asm[ep] = assertIssuerScoped(issuer, asm[ep], ep); } catch (e) { return fail(e.code || 'AS_ENDPOINT', e.message); }
    }
    // Dynamic registration is onboarding, not health: verify is strictly
    // read-only and never POSTs to the registration endpoint (a per-check
    // DCR would mint a new OAuth client on every run). Validate that an
    // advertised endpoint is issuer-scoped, then stop: actual registration
    // belongs to an explicit onboarding workflow with a provisioned token.
    let dcrAdvertised = false;
    if (typeof asm.registration_endpoint === 'string') {
      dcrAdvertised = true;
      try { asm.registration_endpoint = assertIssuerScoped(issuer, asm.registration_endpoint, 'registration_endpoint'); }
      catch (e) { return fail(e.code || 'AS_ENDPOINT', e.message); }
    }
    // Unauthenticated tools/list must 401: no anonymous execution.
    try {
      const r = await this.fetch(pub.publicUrl, {
        method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(8000),
        headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      if (r.status !== 401) return fail('AUTH_BYPASS', `Unauthenticated tools/list answered HTTP ${r.status} (want 401)`);
    } catch { return fail('MCP_UNREACHABLE', 'Tool endpoint unreachable'); }
    if (!verifyToken || !tokenBoundToResource(verifyToken, pub.publicUrl)) {
      return {
        id, publicUrl: pub.publicUrl, verified: false, code: 'OAUTH_REQUIRED',
        message: !verifyToken
          ? (dcrAdvertised
            ? 'Discovery verified (registration endpoint advertised but not exercised); user consent + token still required (no access token provisioned)'
            : 'Discovery verified (no registration endpoint advertised); user consent + token still required (no access token provisioned)')
          : 'Provisioned credential is not bound to this publication resource (aud mismatch); no authenticated probe made',
        issuer, authorizeUrl: asm.authorization_endpoint, registeredClient: null,
      };
    }
    // Authenticated proof with a provisioned token: initialize →
    // notifications/initialized → tools/list, each JSON-RPC-validated
    // (exact id echo, result XOR error, correct envelope version).
    let sessionID = null;
    let protocolVersion = null;
    const post = async (body, useToken, { initialize = false } = {}) => {
      const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
      if (useToken) headers.authorization = `Bearer ${verifyToken}`;
      if (!initialize && sessionID) headers['Mcp-Session-Id'] = sessionID;
      if (!initialize && protocolVersion) headers['Mcp-Protocol-Version'] = protocolVersion;
      const r = await this.fetch(pub.publicUrl, {
        method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(8000), headers,
        body: JSON.stringify(body),
      });
      const responseSession = r.headers?.get?.('Mcp-Session-Id') ?? null;
      const responseProtocol = r.headers?.get?.('Mcp-Protocol-Version') ?? null;
      if (initialize) {
        sessionID = responseSession;
      } else if (responseSession && responseSession !== sessionID) {
        throw new NativeError('MCP_CONTRACT', 'MCP session identity changed during verification');
      }
      if (protocolVersion && responseProtocol && responseProtocol !== protocolVersion) {
        throw new NativeError('MCP_CONTRACT', 'MCP protocol version changed during verification');
      }
      return r;
    };
    const checkRpc = (doc, id, method) => {
      if (!doc || typeof doc !== 'object' || doc.jsonrpc !== '2.0' || doc.id !== id) {
        throw new NativeError('MCP_CONTRACT', `${method}: bad JSON-RPC envelope (id echo/version)`);
      }
      const hasResult = doc.result !== undefined, hasError = doc.error !== undefined;
      if (hasResult === hasError) throw new NativeError('MCP_CONTRACT', `${method}: result/error exclusivity violated`);
      // Upstream error bodies may carry sensitive data: report the
      // numeric code only, never the message text.
      if (hasError) {
        const errCode = typeof doc.error.code === 'number' ? ` (code ${doc.error.code})` : '';
        throw new NativeError('MCP_TOOL_ERROR', `${method}: upstream tool error${errCode}`);
      }
      return doc.result;
    };
    try {
      const rInit = await post({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'ocliv-verify', version: '1' } } }, true, { initialize: true });
      if (rInit.status !== 200) throw new NativeError('MCP_DENIED', `Authenticated initialize answered HTTP ${rInit.status}`);
      const initRes = checkRpc(await readMcpRpc(rInit, 1, 'initialize'), 1, 'initialize');
      if (!initRes || typeof initRes.protocolVersion !== 'string') {
        throw new NativeError('MCP_CONTRACT', 'initialize did not negotiate a protocol version');
      }
      protocolVersion = initRes.protocolVersion;
      const initHeaderProtocol = rInit.headers?.get?.('Mcp-Protocol-Version') ?? null;
      if (initHeaderProtocol && initHeaderProtocol !== protocolVersion) throw new NativeError('MCP_CONTRACT', 'initialize protocol header does not match negotiated version');
      const rNot = await post({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }, true);
      if (![200, 202, 204].includes(rNot.status)) {
        throw new NativeError('MCP_CONTRACT', `notifications/initialized answered HTTP ${rNot.status} (want 200/202/204)`);
      }
      const rList = await post({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, true);
      if (rList.status !== 200) throw new NativeError('MCP_DENIED', `Authenticated tools/list answered HTTP ${rList.status}`);
      const listRes = checkRpc(await readMcpRpc(rList, 2, 'tools/list'), 2, 'tools/list');
      const tools = listRes && Array.isArray(listRes.tools) ? listRes.tools : null;
      if (!tools) throw new NativeError('MCP_CONTRACT', 'tools/list returned no tool array');
      return { id, publicUrl: pub.publicUrl, verified: true, protocolVersion: initRes.protocolVersion, tools: tools.map((t) => t.name) };
    } catch (e) {
      if (e instanceof NativeError) return fail(e.code, e.message);
      return fail('MCP_UNREACHABLE', 'Authenticated tool call failed');
    }
  }

  /** Permanently delete exactly one owned publication, then re-query to
   * confirm it is gone. A failed recheck is reported, never success. */
  async unpublish(id) {
    if (!ROUTE_ID.test(id)) throw new NativeError('INVALID_ID', 'Unknown publication id');
    const body = await this.request('DELETE', `/v1/agent/mcp-routes/${id}`);
    if (!body || body.status !== 'deleted') throw new NativeError('UPSTREAM_CONTRACT', 'Relay did not confirm deletion');
    const pubs = await this.list();
    if (pubs.some((p) => p.id === id)) throw new NativeError('UNCONFIRMED', 'Deletion unconfirmed: route still listed after delete');
    return { id, deleted: true };
  }
}
