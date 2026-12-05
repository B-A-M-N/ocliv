import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { gunzipSync } from 'node:zlib';

const require = createRequire(import.meta.url);

test('the SDK creates a valid deployment archive with the patched tar', async () => {
  const sdk = pathToFileURL(require.resolve('@alpic-ai/sdk'));
  const { createTarArchive } = await import(new URL('./deploy/archive.js', sdk));
  const original = process.cwd();
  const fixture = mkdtempSync(join(tmpdir(), 'ocliv-deploy-archive-'));
  let archive;
  try {
    process.chdir(fixture);
    writeFileSync('fixture.txt', 'Ocliv archive fixture\n');
    archive = await createTarArchive(['fixture.txt']);
    const tar = gunzipSync(readFileSync(archive.archivePath));
    const name = tar.subarray(0, 100).toString().replace(/\0.*$/, '');
    const size = Number.parseInt(tar.subarray(124, 136).toString(), 8);
    assert.equal(name, 'fixture.txt');
    assert.equal(tar.subarray(512, 512 + size).toString(), 'Ocliv archive fixture\n');
  } finally {
    process.chdir(original);
    rmSync(fixture, { recursive: true, force: true });
    if (archive) rmSync(archive.tmpDir, { recursive: true, force: true });
  }
});

test('patched minimatch supports plugin discovery and development watch patterns', () => {
  const skybridge = createRequire(require.resolve('skybridge/server'));
  for (const consumer of [skybridge.resolve('@oclif/core'), require.resolve('nodemon')]) {
    const { minimatch } = createRequire(consumer)('minimatch');
    assert.equal(minimatch('@ocliv/fixture', '@ocliv/*'), true);
    assert.equal(minimatch('src/views/status.tsx', '**/*.tsx', { dot: true }), true);
    assert.equal(minimatch('src/views/status.css', '**/*.tsx', { dot: true }), false);
  }
});
