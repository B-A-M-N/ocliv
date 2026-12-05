'use strict';
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const source = fs.readFileSync('internal/cli/ui/app.js', 'utf8');
const start = source.indexOf('function renderPrivateConnections(');
const end = source.indexOf("document.getElementById('btnCreatePrivateConn')", start);
assert(start >= 0 && end > start);
let row, requests = 0, confirmations = 0;
const wrap = { innerHTML: '', querySelector() { return { appendChild(item) { row = item; } }; } };
const document = {
  getElementById() { return wrap; },
  createElement() {
    const handlers = {};
    return {
      innerHTML: '', handlers,
      querySelector(selector) {
        const action = selector.match(/data-act="([^"]+)"/)[1];
        if (!this.innerHTML.includes(`data-act="${action}"`)) return null;
        return { addEventListener(_name, fn) { handlers[action] = fn; } };
      },
    };
  },
};
const context = {
  document, inFlightConnActions: new Set(), esc: String,
  confirm() { confirmations++; return true; },
  async api() { requests++; if (requests === 1) throw new Error('temporary'); return {}; },
  toast() {}, showGeneratedPrivateConnURL() {}, loadAccessForSelected() {}, encodeURIComponent,
};
vm.runInNewContext(source.slice(start, end), context);
(async () => {
  context.renderPrivateConnections('service', [{ connection_id: 'a', authorization_state: 'Authorized', can_reauthorize: true, can_revoke: true }]);
  const button = { disabled: false };
  await row.handlers.reauth({ target: button });
  assert.equal(button.disabled, false, 'failed action must be retryable');
  await row.handlers.reauth({ target: button });
  assert.equal(requests, 2, 'retry must issue a second request');
  assert.equal(confirmations, 2, 'authorized replacement needs confirmation');
  context.renderPrivateConnections('service', [{ connection_id: 'b', enrollment_state: 'revoked', can_reauthorize: false, can_revoke: false }]);
  assert.equal(row.handlers.reauth, undefined, 'withdrawn enrollment cannot be reauthorized');
  assert.equal(row.handlers.revoke, undefined, 'withdrawn enrollment cannot be revoked again');
  assert.equal(typeof row.handlers.create, 'function', 'withdrawn enrollment offers a new connection');
  console.log('CONTROL_CENTER_R31_UI=OK');
})().catch(err => { console.error(err); process.exitCode = 1; });
