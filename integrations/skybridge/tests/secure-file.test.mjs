import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, symlinkSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { readSecureFileSync, SecureFileError } from '../src/core/secure-file.mjs';
import { loadNativeConfig, deriveKeyID } from '../src/core/ocliv-native.mjs';

test('SEC-003/OCL-SEC-015: readSecureFileSync enforces O_NOFOLLOW, 0600, and bounded size', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ocliv-secfile-'));
  try {
    const valid = join(dir, 'secret.txt');
    writeFileSync(valid, 'top-secret-value\n', { mode: 0o600 });
    chmodSync(valid, 0o600);
    const { content } = readSecureFileSync(valid, { maxBytes: 128, label: 'Test secret' });
    assert.equal(content.trim(), 'top-secret-value');

    // Symlink must be rejected via O_NOFOLLOW.
    const link = join(dir, 'secret.link');
    symlinkSync(valid, link);
    assert.throws(
      () => readSecureFileSync(link, { maxBytes: 128, label: 'Test secret' }),
      (err) => err instanceof SecureFileError && err.kind === 'INSECURE'
    );

    // Group/world readable permissions must be rejected.
    const loose = join(dir, 'loose.txt');
    writeFileSync(loose, 'secret', { mode: 0o644 });
    chmodSync(loose, 0o644);
    assert.throws(
      () => readSecureFileSync(loose, { maxBytes: 128, label: 'Test secret' }),
      (err) => err instanceof SecureFileError && err.kind === 'INSECURE'
    );

    // Oversized file must be rejected.
    const big = join(dir, 'big.txt');
    writeFileSync(big, 'x'.repeat(256), { mode: 0o600 });
    chmodSync(big, 0o600);
    assert.throws(
      () => readSecureFileSync(big, { maxBytes: 64, label: 'Test secret' }),
      (err) => err instanceof SecureFileError && err.kind === 'TOO_LARGE'
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('SEC-003/OCL-SEC-015: loadNativeConfig rejects mismatched OCLIV_AGENT_KEY_ID', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ocliv-native-keyid-'));
  try {
    const seed = randomBytes(32);
    const derived = deriveKeyID(seed);
    const keyFile = join(dir, 'agent.key');
    writeFileSync(keyFile, seed.toString('base64') + '\n', { mode: 0o600 });
    chmodSync(keyFile, 0o600);

    // Matching override succeeds.
    const ok = loadNativeConfig({
      OCLIV_RELAY_URL: 'https://relay.example.test',
      OCLIV_AGENT_KEY_FILE: keyFile,
      OCLIV_AGENT_KEY_ID: `key-${derived}`,
    });
    assert.equal(ok.keyID, `key-${derived}`);

    // Mismatched override fails closed.
    const wrong = derived === '0000000000000000' ? '1111111111111111' : '0000000000000000';
    assert.throws(
      () =>
        loadNativeConfig({
          OCLIV_RELAY_URL: 'https://relay.example.test',
          OCLIV_AGENT_KEY_FILE: keyFile,
          OCLIV_AGENT_KEY_ID: `key-${wrong}`,
        }),
      /does not match loaded agent key/
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
