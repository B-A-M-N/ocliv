const CSRF = document.querySelector('meta[name="ocliv-csrf"]')?.content || '';
let state = { status: null, services: [], onboarding: null, policy: null, requests: [], pendingCount: 0 };

const PERM_DEFS = [
  ['inspect', 'Inspect service status'],
  ['get_url', 'Retrieve service URLs'],
  ['verify', 'Verify endpoints'],
  ['lifecycle', 'Enable, disable & restart service'],
  ['deployment', 'Deploy service (with allowed port)'],
  ['authorize_visitor', 'Approve visitor connections'],
  ['manage_auth_policy', 'Change authentication policies'],
  ['revoke_client', 'Revoke client access'],
  ['remove_publication', 'Permanently remove service'],
];

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window.__toastT);
  window.__toastT = setTimeout(() => { el.style.display = 'none'; }, 5000);
}

async function api(path, opts = {}) {
  const headers = { 'Accept': 'application/json', ...(opts.headers || {}) };
  if (opts.method && opts.method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    headers['X-Ocliv-CSRF'] = CSRF;
  }
  const res = await fetch(path, { credentials: 'same-origin', ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

document.querySelectorAll('nav button').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('nav button').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
    if (btn.dataset.tab === 'access') loadAccessForSelected();
    if (btn.dataset.tab === 'agents') loadAgentsTab();
  });
});

document.getElementById('btnLogout')?.addEventListener('click', async () => {
  try {
    await api('/api/auth/logout', { method: 'POST', body: '{}' });
    document.body.innerHTML = '<main style="padding:40px;text-align:center"><h2>Signed out of Ocliv Control Center</h2><p class="muted">Re-launch via <code>ocliv ui</code> or your desktop app shortcut to start a fresh authenticated session.</p></main>';
  } catch (e) { toast('Logout error: ' + e.message); }
});

async function refreshAll() {
  try {
    const [st, svcs, onb] = await Promise.all([
      api('/api/status'),
      api('/api/services'),
      api('/api/onboarding/status').catch(() => null),
    ]);
    state.status = st;
    state.services = svcs.services || [];
    state.onboarding = onb;
    renderHeader();
    renderServices();
    renderSetup();
    populateAccessSelect();
  } catch (e) { toast('Error: ' + e.message); }
}

function renderHeader() {
  const b = document.getElementById('relayBadge');
  if (state.status?.relay_reachable) {
    b.className = 'pill ok'; b.textContent = 'Relay connected';
  } else {
    b.className = 'pill warn'; b.textContent = 'Relay unreachable';
  }
  document.getElementById('deviceInfo').textContent = `${state.status?.relay_url || ''} · ${state.status?.key_id || 'not enrolled'}`;
}

function describeServiceOperation(s) {
  if (s.desired_state === 'disabled') {
    return { cls: '', label: 'Disabled', detail: '' };
  }
  const phase = s.operation_phase || '';
  const disp = s.recovery_disposition || '';
  const serving = s.observed_state === 'SERVING';
  const verified = serving && s.health === 'READY' && s.current_runtime_verified === true && s.configuration_applied === true;
  if (verified) {
    return { cls: 'ok', label: 'Verified', detail: `Config gen ${s.observed_generation || s.desired_generation || 1} verified` };
  }
  if (phase === 'APPLYING') {
    return { cls: 'warn', label: s.operation_kind === 'start' ? 'Starting' : 'Updating', detail: s.last_error_detail || 'Applying configuration…' };
  }
  if (phase === 'AWAITING_PROOF' || (serving && s.pending_verification && s.configuration_applied === false)) {
    return { cls: 'warn', label: 'Serving · config pending', detail: `Awaiting runtime proof for gen ${s.desired_generation || '?'}` };
  }
  if (phase === 'RECOVERY_NEEDED') {
    if (serving && (disp === 'INSPECT_ONLY' || s.last_error_code === 'PROOF_DEADLINE_EXPIRED' || s.last_error_code === 'CURRENT_RUNTIME_UNVERIFIED')) {
      return { cls: 'warn', label: 'Serving · unverified', detail: s.last_error_detail || 'Transport serving; runtime verification pending' };
    }
    return { cls: 'warn', label: 'Recovering', detail: s.last_error_detail || s.last_error_code || 'Recovery needed' };
  }
  if (serving && s.current_runtime_verified === false) {
    return { cls: 'warn', label: 'Serving · unverified', detail: `Transport serving; current runtime gen ${s.desired_generation || 1} unverified` };
  }
  if (s.observed_state === 'FAULTED' || s.observed_state === 'REVOKED') {
    return { cls: 'warn', label: s.observed_state, detail: s.last_failure || s.last_error_detail || '' };
  }
  return { cls: 'warn', label: s.observed_state || 'Checking', detail: s.last_failure || '' };
}

function renderServices() {
  const grid = document.getElementById('servicesGrid');
  grid.innerHTML = '';
  if (!state.services.length) {
    grid.innerHTML = '<div class="card"><div class="muted">No services configured yet. Click "+ Add service" to share a local MCP server.</div></div>';
    return;
  }
  for (const s of state.services) {
    const card = document.createElement('div');
    card.className = 'card';
    const opState = describeServiceOperation(s);
    card.innerHTML = `
      <div class="row">
        <h3>${esc(s.name)}</h3>
        <span class="pill ${opState.cls}">${esc(opState.label)}</span>
      </div>
      <div class="muted">${esc(s.type?.toUpperCase() || 'MCP')} · ${esc(s.authentication || 'ocliv-managed')}</div>
      ${opState.detail ? `<div class="muted" style="margin-top:4px">${esc(opState.detail)}</div>` : ''}
      <div class="url">${esc(s.public_url || 'URL not yet bound')}</div>
      <div class="actions">
        ${s.public_url ? '<button class="btn" data-act="copy">Copy URL</button>' : ''}
        <button class="btn" data-act="access">Connect / Access</button>
        ${s.desired_state === 'enabled'
          ? '<button class="btn" data-act="disable">Disable</button>'
          : '<button class="btn primary" data-act="enable">Enable</button>'}
        <button class="btn" data-act="reconcile">Repair</button>
        <button class="btn danger" data-act="remove">Remove</button>
      </div>
    `;
    card.querySelector('[data-act="copy"]')?.addEventListener('click', () => {
      navigator.clipboard?.writeText(s.public_url).then(() => toast('Copied URL for ' + s.name));
    });
    card.querySelector('[data-act="access"]').addEventListener('click', () => {
      document.getElementById('accessServiceSelect').value = s.name;
      document.querySelector('nav button[data-tab="access"]').click();
    });
    card.querySelector('[data-act="enable"]')?.addEventListener('click', () => runSvcAction(s.name, 'enable'));
    card.querySelector('[data-act="disable"]')?.addEventListener('click', () => runSvcAction(s.name, 'disable'));
    card.querySelector('[data-act="reconcile"]').addEventListener('click', () => runSvcAction(s.name, 'reconcile'));
    card.querySelector('[data-act="remove"]').addEventListener('click', () => {
      const typed = prompt(`Type "${s.name}" to permanently remove this service and revoke its public route:`);
      if (typed === s.name) runSvcAction(s.name, 'remove');
    });
    grid.appendChild(card);
  }
}

async function runSvcAction(name, action) {
  try {
    toast(`${action} ${name}…`);
    const res = await api(`/api/services/${encodeURIComponent(name)}/${action}`, { method: 'POST', body: '{}' });
    if (res.confirmed) {
      toast(`✓ ${action} ${name} verified`);
    } else if (res.pending_verification && res.current_runtime_verified === false) {
      toast(`⏳ ${action} ${name}: serving transport (config generation ${res.desired_generation || '?'} pending runtime verification)`);
    } else {
      toast(`⚠ ${action} ${name}: ${res.status || res.detail || 'unconfirmed'}`);
    }
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

function populateAccessSelect() {
  const sel = document.getElementById('accessServiceSelect');
  const prev = sel.value;
  sel.innerHTML = '';
  for (const s of state.services) {
    const o = document.createElement('option');
    o.value = s.name; o.textContent = s.name;
    sel.appendChild(o);
  }
  if (prev && state.services.some(s => s.name === prev)) sel.value = prev;
}

document.getElementById('accessServiceSelect').addEventListener('change', loadAccessForSelected);

let accessLoadSeq = 0;

async function loadAccessForSelected(opts = {}) {
  const name = document.getElementById('accessServiceSelect').value;
  if (!name) return;
  if (!opts.keepGeminiBox) {
    const gBox = document.getElementById('geminiResultBox');
    if (gBox && gBox.dataset.service && gBox.dataset.service !== name) {
      gBox.style.display = 'none';
      gBox.textContent = '';
      delete gBox.dataset.service;
    }
  }
  const reqSeq = ++accessLoadSeq;
  const svc = state.services.find(s => s.name === name);
  document.getElementById('connectUrlBox').textContent = svc?.public_url || 'No public URL bound';
  const urlBox = document.getElementById('privateConnUrlBox');
  if (urlBox && urlBox.dataset.service !== name) {
    urlBox.style.display = 'none';
    urlBox.innerHTML = '';
  }
  // One-time agent API key must never linger in the DOM after switching
  // services (OCL-AGENT-008): drop it the same way the private URL box is
  // cleared.
  const agentSecretBox = document.getElementById('agentCredSecretBox');
  if (agentSecretBox && agentSecretBox.dataset.service && agentSecretBox.dataset.service !== name) {
    agentSecretBox.style.display = 'none';
    agentSecretBox.innerHTML = '';
    delete agentSecretBox.dataset.service;
  }
  try {
    const [pend, clis, conns, agentCreds] = await Promise.all([
      api(`/api/services/${encodeURIComponent(name)}/pending`),
      api(`/api/services/${encodeURIComponent(name)}/clients`),
      api(`/api/services/${encodeURIComponent(name)}/connections`).catch(() => ({ connections: [] })),
      api(`/api/services/${encodeURIComponent(name)}/agent-credentials`).catch(() => ({ agent_credentials: [] })),
    ]);
    // Stale-response guard when switching services (OCL-RR-UX-005).
    if (reqSeq !== accessLoadSeq) return;
    renderPrivateConnections(name, conns.connections || []);
    renderAgentCredentials(name, agentCreds.agent_credentials || [], agentCreds.effective_status);
    const pWrap = document.getElementById('pendingList');
    const txs = pend.pending_transactions || [];
    state.pendingCount = txs.length;
    renderSetup();
    if (!txs.length) {
      pWrap.innerHTML = '<div class="muted">No pending login requests. Start OAuth from ChatGPT or your MCP client to review and approve requests here.</div>';
    } else {
      pWrap.innerHTML = '';
      for (const tx of txs) {
        const d = document.createElement('div');
        d.className = 'url';
        const corr = String(tx.challenge || '').slice(0, 14);
        d.innerHTML = `
          <div><strong>A client is requesting access to ${esc(name)}</strong></div>
          <div class="muted" style="margin-top:4px">
            <strong>Application:</strong> ${esc(tx.client_name || tx.client_id)} (claimed name)<br>
            <strong>Access requested:</strong> ${esc(tx.scope || 'Use MCP tools')}<br>
            <strong>Redirect:</strong> ${esc(tx.redirect_uri)}<br>
            <strong>Correlation:</strong> <code>${esc(corr)}…</code> · <strong>Expires:</strong> ${esc(tx.expires_at || '')}
          </div>
          <div class="muted" style="margin-top:6px">Approve only if you initiated this connection. Once approved, access persists until revoked.</div>
          <div class="actions">
            <button class="btn danger" data-d="deny">Deny</button>
            <button class="btn primary" data-d="approve">Approve connection</button>
          </div>`;
        d.querySelector('[data-d="approve"]').addEventListener('click', (ev) => decideTx(name, tx.challenge, 'approve', d));
        d.querySelector('[data-d="deny"]').addEventListener('click', (ev) => decideTx(name, tx.challenge, 'deny', d));
        pWrap.appendChild(d);
      }
    }
    const cWrap = document.getElementById('clientsTableWrap');
    const list = clis.clients || [];
    if (!list.length) {
      cWrap.innerHTML = `<div class="muted" style="margin-top:8px">${esc(clis.detail || 'No authorized clients yet.')}</div>`;
    } else {
      cWrap.innerHTML = '<table><thead><tr><th>Client</th><th>Method</th><th>Status</th><th>Authorized</th><th></th></tr></thead><tbody></tbody></table>';
      const tbody = cWrap.querySelector('tbody');
      for (const c of list) {
        const tr = document.createElement('tr');
        tr.innerHTML = `<td><strong>${esc(c.client_name || 'Unnamed')}</strong><div class="muted">${esc(c.client_id)}</div></td>
          <td>${esc(c.auth_method)}</td><td>${esc(c.status)}</td><td class="muted">${esc(c.authorized_at || '')}</td>
          <td>${c.status !== 'revoked' ? '<button class="btn danger">Revoke</button>' : ''}</td>`;
        tr.querySelector('button')?.addEventListener('click', async () => {
          await api(`/api/services/${encodeURIComponent(name)}/revoke-client`, { method: 'POST', body: JSON.stringify({ client_id: c.client_id }) });
          toast('Revoked client ' + c.client_id);
          loadAccessForSelected();
        });
        tbody.appendChild(tr);
      }
    }
  } catch (e) {
    const pWrap = document.getElementById('pendingList');
    if (pWrap) pWrap.innerHTML = `<div class="err">Could not load pending authorization requests: ${esc(e.message)}</div>`;
    toast('Access load error: ' + e.message);
  }
}

const inFlightConnActions = new Set();

function showGeneratedPrivateConnURL(serviceName, res) {
  const box = document.getElementById('privateConnUrlBox');
  if (!box || !res || !res.enrollment_url) return;
  box.dataset.service = serviceName;
  box.style.display = 'block';
  box.innerHTML = `
    <div><strong>Private Connection URL ready</strong> (${esc(res.enrollment_id || '')})</div>
    <div class="muted" style="margin-top:4px">Paste this single URL into ChatGPT or your MCP client (leave OAuth Client ID &amp; Secret blank). Single-use; expires ${esc(res.expires_at || '')}.</div>
    <div style="margin-top:8px;word-break:break-all"><code id="privateConnUrlValue">${esc(res.enrollment_url)}</code></div>
    <div class="actions" style="margin-top:8px">
      <button class="btn primary" id="btnCopyPrivateConnUrl">Copy Connection URL</button>
    </div>`;
  box.querySelector('#btnCopyPrivateConnUrl')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(res.enrollment_url);
      toast('Copied private connection URL');
    } catch (_) {
      toast('Select and copy the URL above');
    }
  });
}

function renderPrivateConnections(serviceName, list) {
  const wrap = document.getElementById('privateConnectionsWrap');
  if (!wrap) return;
  if (!list.length) {
    wrap.innerHTML = '<div class="muted">No private connections yet. Click "Generate Connection URL" above to connect ChatGPT or another MCP client.</div>';
    return;
  }
  wrap.innerHTML = '<table><thead><tr><th>Connection</th><th>Status</th><th>Scopes</th><th></th></tr></thead><tbody></tbody></table>';
  const tbody = wrap.querySelector('tbody');
  for (const c of list) {
    const tr = document.createElement('tr');
    const canReauth = c.can_reauthorize === true;
    const canRevoke = c.can_revoke === true;
    tr.innerHTML = `
      <td><strong>${esc(c.label || 'Private MCP')}</strong><div class="muted">${esc(c.connection_id)}${c.client_id ? ' · ' + esc(c.client_id) : ''}</div></td>
      <td>${esc(c.authorization_state || c.lifecycle_state || c.enrollment_state)}${c.activity_state ? ' · ' + esc(c.activity_state) : ''}</td>
      <td class="muted">${esc((c.allowed_scopes || []).join(' '))}</td>
      <td class="actions">
        ${canReauth ? '<button class="btn" data-act="reauth">Reauthorize</button>' : ''}
        ${canRevoke ? '<button class="btn danger" data-act="revoke">Revoke</button>' : ''}
        ${!canReauth && !canRevoke ? '<button class="btn" data-act="create">Create new</button>' : ''}
      </td>`;
    tr.querySelector('[data-act="create"]')?.addEventListener('click', () => {
      document.getElementById('privateConnLabel')?.focus();
    });
    tr.querySelector('[data-act="reauth"]')?.addEventListener('click', async (ev) => {
      if (c.authorization_state === 'Authorized' && !confirm('Reauthorizing invalidates the previous connection. Continue?')) return;
      const k = 'reauth:' + c.connection_id;
      if (inFlightConnActions.has(k)) return;
      inFlightConnActions.add(k);
      ev.target.disabled = true;
      try {
        const res = await api(`/api/services/${encodeURIComponent(serviceName)}/connections/reauthorize`, {
          method: 'POST',
          body: JSON.stringify({ connection_id: c.connection_id }),
        });
        showGeneratedPrivateConnURL(serviceName, res);
        toast('Generated replacement connection URL');
        loadAccessForSelected();
      } catch (e) {
        toast('Reauthorize failed: ' + e.message);
      } finally {
        inFlightConnActions.delete(k);
        ev.target.disabled = false;
      }
    });
    tr.querySelector('[data-act="revoke"]')?.addEventListener('click', async (ev) => {
      const k = 'revoke:' + c.connection_id;
      if (inFlightConnActions.has(k)) return;
      inFlightConnActions.add(k);
      ev.target.disabled = true;
      try {
        await api(`/api/services/${encodeURIComponent(serviceName)}/connections/revoke`, {
          method: 'POST',
          body: JSON.stringify({ connection_id: c.connection_id }),
        });
        toast('Revoked connection ' + c.connection_id);
        loadAccessForSelected();
      } catch (e) {
        toast('Revoke failed: ' + e.message);
      } finally {
        inFlightConnActions.delete(k);
        ev.target.disabled = false;
      }
    });
    tbody.appendChild(tr);
  }
}

document.getElementById('btnCreatePrivateConn')?.addEventListener('click', async (ev) => {
  const name = document.getElementById('accessServiceSelect')?.value;
  if (!name) return toast('Select a service first');
  const label = (document.getElementById('privateConnLabel')?.value || '').trim() || 'Private MCP';
  ev.target.disabled = true;
  try {
    const res = await api(`/api/services/${encodeURIComponent(name)}/connections`, {
      method: 'POST',
      body: JSON.stringify({ label }),
    });
    showGeneratedPrivateConnURL(name, res);
    toast('Private connection URL generated');
    loadAccessForSelected();
  } catch (e) {
    toast('Create connection failed: ' + e.message);
  } finally {
    ev.target.disabled = false;
  }
});

const inFlightTxDecisions = new Set();
async function decideTx(name, challenge, decision, cardEl) {
  if (inFlightTxDecisions.has(challenge)) return;
  inFlightTxDecisions.add(challenge);
  const btns = cardEl ? cardEl.querySelectorAll('button') : [];
  btns.forEach((b) => { b.disabled = true; });
  try {
    const res = await api(`/api/services/${encodeURIComponent(name)}/decide-tx`, { method: 'POST', body: JSON.stringify({ challenge, decision }) });
    if (decision === 'approve') {
      toast('Operator approval committed — awaiting browser redirect & OAuth completion');
    } else {
      toast('Authorization request denied');
    }
    loadAccessForSelected();
    return res;
  } catch (e) {
    btns.forEach((b) => { b.disabled = false; });
    toast('Error: ' + e.message);
  } finally {
    inFlightTxDecisions.delete(challenge);
  }
}

// Agent API key management (OCL-AGENT-008): create with one-time secret
// display, rotate, and immediate revoke. The raw key is shown exactly once in
// the DOM and never written to localStorage/sessionStorage or any inventory
// response.
const inFlightAgentCredActions = new Set();

// One-time agent secrets must never be written into a panel that now
// belongs to a different service (OCL-R28-018): if the operator switched
// services while the request was in flight, show a stable completion
// dialog naming the originating service instead — the secret is never
// silently dropped.
function showAgentSecretForService(originService, kind, res) {
  const current = document.getElementById('accessServiceSelect')?.value;
  if (current && current !== originService) {
    showAgentSecretCrossService(originService, kind, res);
    return;
  }
  showAgentSecret(originService, kind, res);
}

function showAgentSecretCrossService(originService, kind, res) {
  const box = document.getElementById('agentCredSecretBox');
  if (!box) return;
  const cfg = res.mcp_client_config ? JSON.stringify(res.mcp_client_config, null, 2) : '';
  const credID = res.credential?.id || res.rotated_credential_id || '';
  box.dataset.service = originService;
  box.style.display = '';
  box.innerHTML = `
    <div><strong>Agent API key ready — service: ${esc(originService)}</strong></div>
    <div class="muted" style="margin-top:4px">You switched to another service while this ${kind === 'rotate' ? 'rotation' : 'creation'} was in flight. The key below belongs to <strong>${esc(originService)}</strong>${credID ? ` (credential ${esc(credID)})` : ''}, not the currently selected service. It is shown once — save it now.</div>
    <div style="margin-top:6px;word-break:break-all"><code id="agentSecretValue">${esc(res.api_key)}</code></div>
    <div class="muted" style="margin-top:6px">Endpoint: <code>${esc(res.mcp_url || '')}</code></div>
    <div class="actions" style="margin-top:8px">
      <button class="btn primary" id="btnCopyAgentSecret">Copy API Key</button>
      ${cfg ? '<button class="btn" id="btnCopyAgentCfg">Copy MCP Client Config</button>' : ''}
      ${credID ? `<button class="btn danger" id="btnRevokeUnseenAgentCred">Revoke ${esc(credID)}</button>` : ''}
    </div>
    ${cfg ? `<pre style="margin-top:8px;white-space:pre-wrap;word-break:break-all">${esc(cfg)}</pre>` : ''}`;
  box.querySelector('#btnCopyAgentSecret')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(res.api_key);
      toast('Copied API key');
    } catch (_) {
      toast('Select and copy the key above');
    }
  });
  box.querySelector('#btnCopyAgentCfg')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(cfg);
      toast('Copied MCP client config');
    } catch (_) {
      toast('Select and copy the config above');
    }
  });
  box.querySelector('#btnRevokeUnseenAgentCred')?.addEventListener('click', async () => {
    try {
      await api(`/api/services/${encodeURIComponent(originService)}/agent-credentials/revoke`, {
        method: 'POST',
        body: JSON.stringify({ credential_id: credID }),
      });
      toast('Revoked unseen credential ' + credID + ' on ' + originService);
    } catch (e) {
      toast('Revoke failed: ' + e.message);
    }
  });
}

function showAgentSecret(serviceName, kind, res) {
  const box = document.getElementById('agentCredSecretBox');
  if (!box) return;
  box.dataset.service = serviceName;
  box.style.display = '';
  const cfg = res.mcp_client_config ? JSON.stringify(res.mcp_client_config, null, 2) : '';
  box.innerHTML = `
    <div><strong>${kind === 'rotate' ? 'Replacement API key' : 'API key'} (shown once — save it now)</strong></div>
    <div style="margin-top:6px;word-break:break-all"><code id="agentSecretValue">${esc(res.api_key)}</code></div>
    <div class="muted" style="margin-top:6px">Endpoint: <code>${esc(res.mcp_url || '')}</code></div>
    <div class="actions" style="margin-top:8px">
      <button class="btn primary" id="btnCopyAgentSecret">Copy API Key</button>
      ${cfg ? '<button class="btn" id="btnCopyAgentCfg">Copy MCP Client Config</button>' : ''}
    </div>
    ${cfg ? `<pre style="margin-top:8px;white-space:pre-wrap;word-break:break-all">${esc(cfg)}</pre>` : ''}`;
  box.querySelector('#btnCopyAgentSecret')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(res.api_key);
      toast('Copied API key');
    } catch (_) {
      toast('Select and copy the key above');
    }
  });
  box.querySelector('#btnCopyAgentCfg')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(cfg);
      toast('Copied MCP client config');
    } catch (_) {
      toast('Select and copy the config above');
    }
  });
}

function renderAgentCredentials(serviceName, list, effectiveStatus) {
  const wrap = document.getElementById('agentCredsWrap');
  if (!wrap) return;
  if (!list.length) {
    wrap.innerHTML = '<div class="muted">No agent API keys yet. Click "Generate API Key" above to connect an autonomous agent.</div>';
    return;
  }
  wrap.innerHTML = '<table><thead><tr><th>Agent</th><th>Status</th><th>Expires</th><th></th></tr></thead><tbody></tbody></table>';
  const tbody = wrap.querySelector('tbody');
  const now = Date.now();
  const eff = effectiveStatus || {};
  for (const c of list) {
    const tr = document.createElement('tr');
    const revoked = !!c.revoked_at;
    const expired = c.expires_at && (new Date(c.expires_at).getTime() < now);
    // Prefer the relay's authoritative durable status (OCL-R28-017); fall
    // back to the local revoked/expired computation when it is absent
    // (older relay). Service availability is intentionally not mixed in.
    const known = ['active', 'expired', 'revoked', 'identity_revoked', 'policy_denied'];
    const state = known.includes(eff[c.id]) ? eff[c.id] : (revoked ? 'revoked' : expired ? 'expired' : 'unknown');
    const stateLabel = ({active:'Active', expired:'Expired', revoked:'Revoked', identity_revoked:'Identity revoked', policy_denied:'Policy denied', unknown:'Unverified'})[state];
    tr.innerHTML = `
      <td><strong>${esc(c.label || 'Agent')}</strong><div class="muted">${esc(c.id)}${c.client_id ? ' · ' + esc(c.client_id) : ''}</div></td>
      <td>${esc(stateLabel)}${c.last_used_at ? `<div class="muted">last used ${esc(c.last_used_at.slice(0, 10))}</div>` : ''}</td>
      <td class="muted">${esc((c.expires_at || '').slice(0, 10))}</td>
      <td class="actions">
        ${state === 'active' ? '<button class="btn" data-act="rotate">Rotate</button>' : ''}
        ${state !== 'revoked' ? '<button class="btn danger" data-act="revoke">Revoke</button>' : ''}
      </td>`;
    tr.querySelector('[data-act="rotate"]')?.addEventListener('click', async (ev) => {
      const k = 'rot:' + c.id;
      if (inFlightAgentCredActions.has(k)) return;
      inFlightAgentCredActions.add(k);
      ev.target.disabled = true;
      try {
        const res = await api(`/api/services/${encodeURIComponent(serviceName)}/agent-credentials/rotate`, {
          method: 'POST',
          body: JSON.stringify({ credential_id: c.id }),
        });
        // Tag captured at call time: if the operator switched services
        // while this request was in flight, the secret must surface for
        // the ORIGINATING service, never the now-selected one (OCL-R28-018).
        showAgentSecretForService(serviceName, 'rotate', res);
        toast('Rotated agent credential ' + c.id + ' on ' + serviceName);
        loadAccessForSelected();
      } catch (e) {
        toast('Rotate failed: ' + e.message);
      } finally {
        inFlightAgentCredActions.delete(k);
      }
    });
    tr.querySelector('[data-act="revoke"]')?.addEventListener('click', async (ev) => {
      const k = 'rev:' + c.id;
      if (inFlightAgentCredActions.has(k)) return;
      inFlightAgentCredActions.add(k);
      ev.target.disabled = true;
      try {
        await api(`/api/services/${encodeURIComponent(serviceName)}/agent-credentials/revoke`, {
          method: 'POST',
          body: JSON.stringify({ credential_id: c.id }),
        });
        toast('Revoked agent credential ' + c.id);
        loadAccessForSelected();
      } catch (e) {
        toast('Revoke failed: ' + e.message);
      } finally {
        inFlightAgentCredActions.delete(k);
      }
    });
    tbody.appendChild(tr);
  }
}

document.getElementById('btnCreateAgentCred')?.addEventListener('click', async (ev) => {
  const name = document.getElementById('accessServiceSelect')?.value;
  if (!name) return toast('Select a service first');
  const label = (document.getElementById('agentCredLabel')?.value || '').trim();
  const days = parseInt(document.getElementById('agentCredDays')?.value || '30', 10);
  ev.target.disabled = true;
  try {
    const res = await api(`/api/services/${encodeURIComponent(name)}/agent-credentials`, {
      method: 'POST',
      body: JSON.stringify({ label, ttl_seconds: days * 24 * 3600 }),
    });
    // Tag captured at call time (OCL-R28-018): a late response after a
    // service switch must not write the secret into the other service's
    // panel and must never be silently dropped.
    showAgentSecretForService(name, 'create', res);
    toast('Agent API key generated for ' + name);
    loadAccessForSelected();
  } catch (e) {
    toast('Create agent credential failed: ' + e.message);
  } finally {
    ev.target.disabled = false;
  }
});

document.getElementById('btnCopyAccessUrl').addEventListener('click', () => {
  const u = document.getElementById('connectUrlBox').textContent;
  if (u.startsWith('https://')) navigator.clipboard?.writeText(u).then(() => toast('Copied MCP URL'));
});

document.getElementById('btnTrustChatGPT').addEventListener('click', async () => {
  const name = document.getElementById('accessServiceSelect').value;
  if (!name) return;
  try {
    await api(`/api/services/${encodeURIComponent(name)}/trust`, { method: 'POST', body: JSON.stringify({ preset: 'chatgpt' }) });
    toast('ChatGPT redirect trusted on ' + name);
  } catch (e) { toast('Error: ' + e.message); }
});

async function connectGemini(opts = {}) {
  const name = document.getElementById('accessServiceSelect').value;
  if (!name) return;
  const redirectUri = (document.getElementById('geminiRedirectInput')?.value || '').trim();
  try {
    const r = await api(`/api/services/${encodeURIComponent(name)}/connect-google`, {
      method: 'POST',
      body: JSON.stringify({ type: 'gemini', redirect_uri: redirectUri, ...opts }),
    });
    const box = document.getElementById('geminiResultBox');
    box.style.display = 'block';
    box.dataset.service = name;
    const rawSecret = r.client_secret || '';
    // Mask one-time client secret by default with explicit reveal/copy controls (OCL-RR-UX-006).
    box.innerHTML = `<strong>Gemini / Google OAuth Client (${r.idempotent ? 'Already Configured — Idempotent' : 'Provisioned'} · policy=${esc(r.refresh_policy || 'google_confidential')}):</strong><br>
      MCP URL: <code>${esc(r.url)}</code><br>
      Client ID: <code>${esc(r.client_id)}</code><br>
      ${rawSecret ? `One-time Client Secret: <code id="geminiSecretVal">••••••••••••••••</code> <button class="btn" id="btnToggleGeminiSecret" type="button">Reveal</button> <button class="btn" id="btnCopyGeminiSecret" type="button">Copy</button><br>` : ''}
      <span class="muted">${esc(r.detail || '')}</span>`;
    if (rawSecret) {
      let revealed = false;
      const valEl = document.getElementById('geminiSecretVal');
      const toggleBtn = document.getElementById('btnToggleGeminiSecret');
      const copyBtn = document.getElementById('btnCopyGeminiSecret');
      toggleBtn?.addEventListener('click', () => {
        revealed = !revealed;
        valEl.textContent = revealed ? rawSecret : '••••••••••••••••';
        toggleBtn.textContent = revealed ? 'Hide' : 'Reveal';
      });
      copyBtn?.addEventListener('click', () => {
        navigator.clipboard?.writeText(rawSecret).then(() => toast('Copied one-time client secret'));
      });
    }
    loadAccessForSelected({ keepGeminiBox: true });
  } catch (e) { toast('Gemini connect error: ' + e.message); }
}

document.getElementById('btnConnectGemini')?.addEventListener('click', () => connectGemini({ update: false }));
document.getElementById('btnRotateGemini')?.addEventListener('click', () => connectGemini({ update: true, reconnect: true }));
document.getElementById('btnRevokeGemini')?.addEventListener('click', async () => {
  const name = document.getElementById('accessServiceSelect').value;
  if (!name) return;
  try {
    await api(`/api/services/${encodeURIComponent(name)}/connect-google`, { method: 'DELETE' });
    const box = document.getElementById('geminiResultBox');
    box.style.display = 'block';
    box.innerHTML = '<strong>Gemini / Google client revoked.</strong> Click Rotate Gemini to reconnect with a fresh client.';
    loadAccessForSelected();
  } catch (e) { toast('Gemini revoke error: ' + e.message); }
});

document.getElementById('btnVerifyAccess').addEventListener('click', async () => {
  const name = document.getElementById('accessServiceSelect').value;
  if (!name) return;
  try {
    const r = await api(`/api/services/${encodeURIComponent(name)}/verify`, { method: 'POST', body: '{}' });
    const st = r.stages || {};
    document.getElementById('verifyResult').innerHTML = `
      <div>Checked at: ${esc(r.checked_at || '')} · Source: <strong>${esc(r.verification_source || 'read_only_discovery')}</strong></div>
      <div>Endpoint: <strong>${esc(st.public_endpoint_reachable)}</strong> · OAuth: <strong>${esc(st.oauth_discovery_compatible)}</strong> · Auth MCP: <strong>${esc(st.authenticated_mcp_handshake)}</strong></div>
      <div>Events Discovered: <strong>${esc(st.events_advertised)}</strong> · Events List: <strong>${esc(st.events_list_verified || 'UNKNOWN')}</strong> · Events Sub: <strong>${esc(st.events_subscription_verified)}</strong> · Callback: <strong>${esc(st.callback_delivery_verified)}</strong> · External Client: <strong>${esc(st.external_client_acceptance)}</strong></div>`;
  } catch (e) { toast('Verify error: ' + e.message); }
});

// ==================== AGENTS & PERMISSIONS (PER-SERVICE GRANTS + REVISION CAS) ====================

async function loadAgentsTab() {
  try {
    const [pol, reqs] = await Promise.all([api('/api/agents/permissions'), api('/api/agents/requests')]);
    state.policy = pol;
    state.requests = reqs.requests || [];
    renderApprovalRequests();
    renderPrincipalAndServiceSelectors();
  } catch (e) { toast('Agents load error: ' + e.message); }
}

function renderApprovalRequests() {
  const wrap = document.getElementById('approvalRequestsWrap');
  const pending = state.requests.filter(r => r.status === 'PENDING');
  if (!pending.length) {
    wrap.innerHTML = '<div class="muted">No pending agent permission requests.</div>';
    return;
  }
  wrap.innerHTML = '';
  for (const r of pending) {
    const d = document.createElement('div');
    d.className = 'url';
    const argsStr = r.intent?.arguments ? JSON.stringify(r.intent.arguments) : '{}';
    d.innerHTML = `
      <div><strong>${esc(r.principal)}</strong> requests <strong>${esc(r.action)}</strong> (${esc(r.permission)}) on <strong>${esc(r.service || '(global)')}</strong></div>
      <div class="muted">Exact arguments: <code>${esc(argsStr)}</code> · Expires: ${esc(r.expires_at || '')}</div>
      <div class="muted">Allow Once authorizes ONLY this exact operation &amp; arguments. Allow Persistently grants <strong>${esc(r.permission)}</strong> on <strong>${esc(r.service || '(global)')}</strong> only.</div>
      <div class="actions">
        <button class="btn" data-d="allow_once">Allow Once (Exact Intent)</button>
        <button class="btn primary" data-d="allow_persistent">Allow Persistently (This Service Only)</button>
        <button class="btn danger" data-d="deny">Deny</button>
      </div>`;
    for (const btn of d.querySelectorAll('button')) {
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/agents/requests/${encodeURIComponent(r.request_id)}/decide`, { method: 'POST', body: JSON.stringify({ decision: btn.dataset.d }) });
          toast(`Request ${btn.dataset.d}`);
          loadAgentsTab();
        } catch (err) { toast('Decision error: ' + err.message); }
      });
    }
    wrap.appendChild(d);
  }
}

function renderPrincipalAndServiceSelectors() {
  const pSel = document.getElementById('principalSelect');
  const agents = state.policy?.agents || {};
  const keys = Object.keys(agents);
  if (!keys.length) keys.push('local-stdio');
  const prevP = pSel.value || keys[0];
  pSel.innerHTML = '';
  for (const k of keys) {
    const o = document.createElement('option');
    o.value = k; o.textContent = k;
    pSel.appendChild(o);
  }
  pSel.value = keys.includes(prevP) ? prevP : keys[0];

  const sSel = document.getElementById('permServiceSelect');
  const prevS = sSel.value;
  sSel.innerHTML = '';
  for (const s of state.services) {
    const o = document.createElement('option');
    o.value = s.name;
    o.dataset.serviceId = s.service_id || '';
    o.textContent = s.name;
    sSel.appendChild(o);
  }
  if (prevS && state.services.some(s => s.name === prevS)) sSel.value = prevS;
  renderGrantEditor();
}

function renderGrantEditor() {
  const principal = document.getElementById('principalSelect').value;
  const serviceName = document.getElementById('permServiceSelect').value;
  const svcObj = state.services.find(s => s.name === serviceName);
  const serviceId = svcObj?.service_id || '';
  const rule = (state.policy?.agents || {})[principal] || { grants: [] };
  const grant = (rule.grants || []).find(g => (serviceId && g.service_id === serviceId) || g.service_name === serviceName) || { actions: [], allowed_ports: [] };
  const active = new Set(grant.actions || []);
  const box = document.getElementById('permCheckboxes');
  box.innerHTML = '';
  for (const [key, label] of PERM_DEFS) {
    const lbl = document.createElement('label');
    lbl.className = 'checkitem';
    lbl.innerHTML = `<input type="checkbox" data-k="${key}" ${active.has(key) ? 'checked' : ''}><span>${esc(label)}</span>`;
    box.appendChild(lbl);
  }
  document.getElementById('permRevInfo').textContent = `Policy revision: ${state.policy?.revision ?? 0} · Editing exact grant for "${principal}" on "${serviceName || '(no service)'}"`;
}

document.getElementById('principalSelect').addEventListener('change', renderGrantEditor);
document.getElementById('permServiceSelect').addEventListener('change', renderGrantEditor);

document.getElementById('btnSavePerms').addEventListener('click', async () => {
  const principal = document.getElementById('principalSelect').value;
  const serviceName = document.getElementById('permServiceSelect').value;
  if (!principal || !serviceName) { toast('Select both a principal and a service.'); return; }
  const svcObj = state.services.find(s => s.name === serviceName);
  const serviceId = svcObj?.service_id || '';
  const actions = [];
  document.querySelectorAll('#permCheckboxes input').forEach(i => { if (i.checked) actions.push(i.dataset.k); });

  if (!state.policy.agents) state.policy.agents = {};
  const rule = state.policy.agents[principal] || { grants: [] };
  const grants = (rule.grants || []).filter(g => !((serviceId && g.service_id === serviceId) || g.service_name === serviceName));
  if (actions.length > 0) {
    const existing = (rule.grants || []).find(g => (serviceId && g.service_id === serviceId) || g.service_name === serviceName);
    grants.push({
      service_id: serviceId || existing?.service_id || '',
      service_name: serviceName,
      actions,
      allowed_ports: existing?.allowed_ports || [],
      allowed_auth_modes: existing?.allowed_auth_modes || ['ocliv-managed'],
    });
  }
  state.policy.agents[principal] = { grants };
  try {
    const saved = await api('/api/agents/permissions', {
      method: 'PUT',
      body: JSON.stringify({ expected_revision: state.policy.revision ?? 0, policy: state.policy }),
    });
    state.policy = saved.policy;
    renderGrantEditor();
    toast(`✓ Saved permissions for ${principal} on ${serviceName} (rev ${state.policy.revision})`);
  } catch (e) { toast('Save error: ' + e.message); }
});

// ==================== SETUP, UPDATES & DIAGNOSTICS ====================

function computeFirstRunStage(status, services, pendingCount) {
  const svcs = services || [];
  const enrolled = Boolean(status?.key_id);
  const reachable = Boolean(status?.relay_reachable);
  const published = svcs.some(s => Boolean(s.public_url));
  const recovering = svcs.some(s =>
    s.desired_state === 'enabled' &&
    (s.operation_phase === 'RECOVERY_NEEDED' || s.operation_phase === 'APPLYING' || s.observed_state === 'FAULTED')
  );
  const verified = svcs.some(s =>
    s.desired_state === 'enabled' &&
    s.observed_state === 'SERVING' &&
    s.health === 'READY' &&
    s.current_runtime_verified === true &&
    s.configuration_applied === true
  );
  if (!enrolled) {
    return { cls: 'warn', label: 'Installed · not enrolled', detail: 'Enroll this device with your relay to start publishing services.' };
  }
  if (!reachable) {
    return { cls: 'warn', label: 'Enrolled · relay unreachable', detail: 'Check relay connectivity and TLS certificate status.' };
  }
  if (!published) {
    return { cls: 'warn', label: 'Enrolled · ready to publish', detail: 'Add a service on the Services tab to publish your first HTTPS endpoint.' };
  }
  if (recovering) {
    return { cls: 'warn', label: 'Recovering', detail: 'One or more services are applying configuration or recovering runtime proof.' };
  }
  if (pendingCount > 0) {
    return { cls: 'warn', label: `Awaiting authorization (${pendingCount})`, detail: 'Review and approve the pending OAuth request on the Access tab.' };
  }
  if (verified) {
    return { cls: 'ok', label: 'Connected', detail: 'Relay reachable and at least one published service is runtime-verified.' };
  }
  return { cls: 'warn', label: 'Published · verification pending', detail: 'Service URL bound; awaiting verified runtime readiness.' };
}

function renderSetup() {
  const v = state.status?.version || {};
  const onb = state.onboarding;
  const box = document.getElementById('setupStatusBox');
  if (!box) return;
  let stageHTML = '';
  if (onb && Array.isArray(onb.stages)) {
    const pillCls = st => st === 'complete' ? 'ok' : (st === 'blocked' ? 'bad' : 'warn');
    stageHTML = `
      <div class="row" style="margin-bottom:8px">
        <strong>Onboarding Stage:</strong>
        <span class="pill ${onb.setup_blocker ? 'bad' : (onb.current_stage === 'maintain' ? 'ok' : 'warn')}">${esc(onb.current_stage || 'configure')}</span>
      </div>
      <div id="onboardingStages" style="margin-bottom:12px">
        ${onb.stages.map(s => `
          <div style="padding:6px 0;border-bottom:1px solid rgba(255,255,255,0.08)">
            <div class="row">
              <strong>${esc(s.title)}</strong>
              <span class="pill ${pillCls(s.status)}">${esc(s.status)}</span>
              ${s.requires_elevation ? '<span class="muted">(requires elevated shell)</span>' : ''}
            </div>
            <div class="muted">${esc(s.detail)}</div>
            ${s.id === 'enroll' && s.status !== 'complete' ? `
              <form id="onboardingEnrollForm" class="row" style="margin-top:6px;gap:6px">
                <input name="relay_url" placeholder="https://relay.example.org" value="${esc(onb.relay_url || '')}" required />
                <input type="password" name="enrollment_code" autocomplete="off" placeholder="Enrollment code" required />
                <button type="submit">Enroll</button>
              </form>` : ''}
            ${s.id === 'publish' && s.status !== 'complete' ? `
              <div style="margin-top:6px"><button type="button" data-onb-action="publish">Publish First Service</button></div>` : ''}
            ${s.id === 'connect' && (state.services || []).length > 0 ? `
              <div class="row" style="margin-top:6px;gap:6px">
                <select id="onbConnectSvc">${(state.services || []).map(sv => `<option value="${esc(sv.name)}">${esc(sv.name)}</option>`).join('')}</select>
                <select id="onbConnectKind"><option value="chatgpt">ChatGPT</option><option value="claude">Claude</option><option value="cursor">Cursor</option><option value="generic">Generic MCP</option></select>
                <button type="button" data-onb-action="connect-guide">Get Connection Guide</button>
              </div>
              <pre id="onbConnectGuideOut" class="muted" style="white-space:pre-wrap;margin-top:6px"></pre>` : ''}
            ${s.id === 'maintain' && onb.needs_recovery_count > 0 ? `
              <div style="margin-top:6px"><button type="button" data-onb-action="recover">Run Recovery (${onb.needs_recovery_count})</button></div>` : ''}
            ${s.cli_command && s.requires_elevation ? `<div class="muted" style="margin-top:4px"><code>${esc(s.cli_command)}</code></div>` : ''}
          </div>
        `).join('')}
      </div>`;
  } else {
    const stage = computeFirstRunStage(state.status, state.services, state.pendingCount || 0);
    stageHTML = `
      <div class="row" style="margin-bottom:8px">
        <strong>Onboarding State:</strong>
        <span class="pill ${stage.cls}">${esc(stage.label)}</span>
      </div>
      <div class="muted" style="margin-bottom:8px">${esc(stage.detail)}</div>`;
  }
  box.innerHTML = `
    ${stageHTML}
    <div><strong>Relay:</strong> ${esc(state.status?.relay_url || 'not configured')}</div>
    <div><strong>Publisher Key:</strong> ${esc(state.status?.key_id || 'not enrolled')}</div>
    <div><strong>Version:</strong> ${esc(v.version || '')} (${esc((v.build_commit || '').slice(0, 12))}, dirty=${v.dirty})</div>
    <div><strong>Schema:</strong> V${esc(v.schema_version || '')}</div>
  `;
  box.querySelector('#onboardingEnrollForm')?.addEventListener('submit', async e => {
    e.preventDefault();
    const form = e.target;
    const btn = form.querySelector('button[type="submit"]');
    const codeInput = form.querySelector('input[name="enrollment_code"]');
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    const fd = new FormData(form);
    try {
      await api('/api/onboarding/enroll', {
        method: 'POST',
        body: JSON.stringify({ relay_url: fd.get('relay_url'), enrollment_code: fd.get('enrollment_code') }),
      });
      toast('✓ Publisher enrolled');
      refreshAll();
    } catch (err) {
      toast('Enrollment failed: ' + err.message);
    } finally {
      if (codeInput) codeInput.value = '';
      if (btn) btn.disabled = false;
    }
  });
  box.querySelector('[data-onb-action="publish"]')?.addEventListener('click', () => {
    document.getElementById('addDialog')?.showModal();
  });
  box.querySelector('[data-onb-action="connect-guide"]')?.addEventListener('click', async () => {
    const svc = box.querySelector('#onbConnectSvc')?.value || '';
    const kind = box.querySelector('#onbConnectKind')?.value || 'generic';
    try {
      const g = await api('/api/onboarding/connect-guide', {
        method: 'POST',
        body: JSON.stringify({ service_name: svc, client_kind: kind }),
      });
      const out = box.querySelector('#onbConnectGuideOut');
      if (out) out.textContent = `URL: ${g.public_url}\nScopes: ${(g.required_scopes || []).join(' ')}\n` + (g.steps || []).join('\n');
    } catch (err) { toast('Connection guide error: ' + err.message); }
  });
  box.querySelector('[data-onb-action="recover"]')?.addEventListener('click', async () => {
    try {
      const r = await api('/api/onboarding/recover', { method: 'POST', body: '{}' });
      const errs = Array.isArray(r.errors) ? r.errors : [];
      const results = Array.isArray(r.results) ? r.results : [];
      if (!r.ok || errs.length > 0) {
        toast(`Recovery partial/failed (recovered=${r.recovered || 0}, errors=${errs.length}): ${errs.join('; ')}`);
      } else {
        const pending = results.filter(x => x.disposition === 'awaiting_proof' || x.disposition === 'inspect_only').length;
        toast(`✓ Recovery sweep: recovered=${r.recovered || 0}, pending=${pending}`);
      }
      refreshAll();
    } catch (err) { toast('Recovery error: ' + err.message); }
  });
}

document.getElementById('btnCheckUpdates')?.addEventListener('click', async () => {
  try {
    const r = await api('/api/setup/update-check');
    document.getElementById('updateStatusBox').textContent = r.message || JSON.stringify(r);
  } catch (e) { toast('Update check error: ' + e.message); }
});

document.getElementById('btnInstallShortcut').addEventListener('click', async () => {
  try {
    const r = await api('/api/setup/install-shortcut', { method: 'POST', body: '{}' });
    toast('✓ Installed shortcut at ' + r.path);
  } catch (e) { toast('Shortcut error: ' + e.message); }
});

const dlg = document.getElementById('addDialog');
document.getElementById('btnAddService').addEventListener('click', () => dlg.showModal());
document.getElementById('btnCancelAdd').addEventListener('click', () => dlg.close());
document.getElementById('btnRefresh').addEventListener('click', refreshAll);
document.getElementById('addServiceForm').addEventListener('submit', async e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    const res = await api('/api/services', {
      method: 'POST',
      body: JSON.stringify({
        name: fd.get('name'),
        port: Number(fd.get('port')),
        path: fd.get('path'),
        type: fd.get('type'),
        authentication: fd.get('authentication'),
      }),
    });
    dlg.close();
    toast(res.confirmed ? '✓ Service added & published' : 'Service configured: ' + (res.detail || res.status));
    refreshAll();
  } catch (err) { toast('Add failed: ' + err.message); }
});

refreshAll();

// OCL-RR-UX-005 / OCL-R3-UX-005: Single-flight visibility-aware polling so
// incoming OAuth approval requests surface automatically without overlapping
// slow-relay requests or polling while hidden / off-tab.
let accessPollInFlight = false;
setInterval(async () => {
  if (document.visibilityState !== 'visible' || accessPollInFlight) return;
  const tab = document.getElementById('tab-access');
  if (tab && !tab.classList.contains('active')) return;
  const sel = document.getElementById('accessServiceSelect');
  if (!sel || !sel.value) return;
  accessPollInFlight = true;
  try {
    await loadAccessForSelected({ keepGeminiBox: true });
  } finally {
    accessPollInFlight = false;
  }
}, 5000);
