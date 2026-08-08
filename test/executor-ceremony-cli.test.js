import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

const execFile = promisify(execFileCallback);
const cliPath = resolve('src/cli.js');

async function run(dataDirectory, ...args) {
  return execFile(process.execPath, [cliPath, ...args, '--data-dir', dataDirectory]);
}

test('executor ceremony CLI exposes only public identity and enforces exact transition expectations', async (t) => {
  const dataDirectory = await mkdtemp(join(tmpdir(), 'guardian-executor-cli-'));
  t.after(() => execFile('/usr/bin/trash', [dataDirectory]));

  const empty = JSON.parse((await run(dataDirectory, 'executor-status', '--json')).stdout);
  assert.deepEqual(empty, { state: 'uninitialized' });

  const initialized = JSON.parse((await run(
    dataDirectory,
    'executor-initialize', '--json',
    '--executor-id', 'guardian.local',
    '--journal-id', 'guardian-journal-operator-confirmed',
  )).stdout);
  assert.equal(initialized.state, 'active');
  assert.equal(initialized.executorId, 'guardian.local');
  assert.equal(initialized.journalId, 'guardian-journal-operator-confirmed');
  assert.doesNotMatch(JSON.stringify(initialized), /PRIVATE KEY/);

  const activePem = (await run(
    dataDirectory,
    'executor-export', '--fingerprint', initialized.active.publicKeyFingerprint,
  )).stdout;
  assert.match(activePem, /^-----BEGIN PUBLIC KEY-----/);
  assert.doesNotMatch(activePem, /PRIVATE KEY/);
  await assert.rejects(
    run(dataDirectory, 'executor-export', '--fingerprint', `sha256:${'0'.repeat(64)}`),
    /does not match an active or pending executor key/,
  );

  const staged = JSON.parse((await run(
    dataDirectory,
    'executor-rotation-stage', '--json',
    '--generation', String(initialized.generation),
    '--old-fingerprint', initialized.active.publicKeyFingerprint,
  )).stdout);
  assert.equal(staged.state, 'pending');
  assert.ok(staged.pending);
  assert.doesNotMatch(JSON.stringify(staged), /PRIVATE KEY/);

  const pendingPem = (await run(
    dataDirectory,
    'executor-export', '--fingerprint', staged.pending.publicKeyFingerprint,
  )).stdout;
  assert.match(pendingPem, /^-----BEGIN PUBLIC KEY-----/);

  const committed = JSON.parse((await run(
    dataDirectory,
    'executor-rotation-commit', '--json',
    '--generation', String(staged.generation),
    '--old-fingerprint', staged.active.publicKeyFingerprint,
    '--new-fingerprint', staged.pending.publicKeyFingerprint,
  )).stdout);
  assert.equal(committed.state, 'active');
  assert.equal(committed.active.publicKeyFingerprint, staged.pending.publicKeyFingerprint);

  const revoked = JSON.parse((await run(
    dataDirectory,
    'executor-revoke', '--json',
    '--generation', String(committed.generation),
    '--fingerprint', committed.active.publicKeyFingerprint,
  )).stdout);
  assert.equal(revoked.state, 'revoked');
  assert.equal(revoked.active, null);
});
