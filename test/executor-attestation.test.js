import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { chmod, lstat, mkdtemp, readFile, stat, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import * as guardian from '../src/index.js';

const execFile = promisify(execFileCallback);
const NOW = '2026-08-08T10:00:00.000Z';
const LATER = '2026-08-08T10:01:00.000Z';
const CHALLENGE = 'a'.repeat(64);

function api(name) {
  assert.equal(
    typeof guardian[name],
    'function',
    `disk-guardian must export ${name}`,
  );
  return guardian[name];
}

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-executor-attestation-'));
  t.after(() => execFile('/usr/bin/trash', [directory]));
  const paths = guardian.resolveGuardianPaths({ dataDirectory: directory });
  return { directory, paths };
}

test('Guardian provisions a separate owner-only Ed25519 executor identity and rejects symlinked material', async (t) => {
  const { directory, paths } = await fixture(t);
  assert.notEqual(paths.executorIdentityPath, paths.authorityTrustPath);

  const ensureExecutorIdentity = api('ensureExecutorIdentity');
  const first = await ensureExecutorIdentity({
    identityPath: paths.executorIdentityPath,
    executorId: 'guardian.local',
    now: NOW,
  });
  assert.equal(first.executorId, 'guardian.local');
  assert.equal(first.generation, 1);
  assert.match(first.journalId, /^guardian-journal-[0-9a-f-]{36}$/);
  assert.match(first.active.keyId, /^guardian-ed25519-[0-9a-f]{32}$/);
  assert.match(first.active.publicKeyFingerprint, /^sha256:[0-9a-f]{64}$/);
  assert.equal((await stat(paths.executorIdentityPath)).mode & 0o777, 0o600);

  await chmod(paths.executorIdentityPath, 0o644);
  await assert.rejects(
    ensureExecutorIdentity({ identityPath: paths.executorIdentityPath, executorId: 'guardian.local', now: NOW }),
    /owner-only regular 0600/,
  );
  await chmod(paths.executorIdentityPath, 0o600);

  const linked = join(directory, 'executor-identity-link.json');
  await symlink(paths.executorIdentityPath, linked);
  await assert.rejects(
    ensureExecutorIdentity({
      identityPath: linked,
      executorId: 'guardian.local',
      now: NOW,
    }),
  );
  assert.equal((await lstat(linked)).isSymbolicLink(), true);
});

test('run journal identity is stable across reads and executor key rotation', async (t) => {
  const { paths } = await fixture(t);
  const initializeExecutorIdentity = api('initializeExecutorIdentity');
  const getExecutorIdentityStatus = api('getExecutorIdentityStatus');
  const stageExecutorIdentityRotation = api('stageExecutorIdentityRotation');
  const commitExecutorIdentityRotation = api('commitExecutorIdentityRotation');
  const identity = await initializeExecutorIdentity({
    identityPath: paths.executorIdentityPath,
    executorId: 'guardian.local',
    now: NOW,
  });
  const first = await getExecutorIdentityStatus({ identityPath: paths.executorIdentityPath });
  const second = await getExecutorIdentityStatus({ identityPath: paths.executorIdentityPath });
  assert.match(first.journalId, /^guardian-journal-[0-9a-f-]{36}$/);
  assert.equal(second.journalId, first.journalId);

  const staged = await stageExecutorIdentityRotation({
    identityPath: paths.executorIdentityPath,
    expectedGeneration: identity.generation,
    expectedOldFingerprint: identity.active.publicKeyFingerprint,
    now: LATER,
  });
  assert.equal(staged.generation, 2);
  assert.equal(staged.active.state, 'active');
  assert.equal(staged.pending.state, 'pending');
  const rotated = await commitExecutorIdentityRotation({
    identityPath: paths.executorIdentityPath,
    expectedGeneration: staged.generation,
    expectedOldFingerprint: identity.active.publicKeyFingerprint,
    expectedNewFingerprint: staged.pending.publicKeyFingerprint,
    now: LATER,
  });
  assert.equal(rotated.generation, 3);
  assert.notEqual(rotated.active.keyId, identity.active.keyId);
  const persisted = JSON.parse(await readFile(paths.executorIdentityPath, 'utf8'));
  const retired = persisted.keys.find(({ keyId }) => keyId === identity.active.keyId);
  assert.equal(retired.state, 'retired');
  assert.equal(Object.hasOwn(retired, 'privateKeyPem'), false);
  assert.equal(
    (await getExecutorIdentityStatus({ identityPath: paths.executorIdentityPath })).journalId,
    first.journalId,
  );
});

test('Guardian emits the exact complete signed bounded page envelope', async (t) => {
  const { paths } = await fixture(t);
  const initializeExecutorIdentity = api('initializeExecutorIdentity');
  const attestRunEventPage = api('attestRunEventPage');
  const store = new guardian.AuthorizedRunStore(paths.authorizedRunPath);
  const identity = await initializeExecutorIdentity({
    identityPath: paths.executorIdentityPath,
    executorId: 'guardian.local',
    now: NOW,
  });
  const unsigned = await store.readEventPage({
    afterSequence: 0,
    afterDigest: guardian.RUN_EVENT_GENESIS_DIGEST,
    limit: 100,
  });
  const signed = await attestRunEventPage({
    identityPath: paths.executorIdentityPath,
    page: unsigned,
    challenge: CHALLENGE,
  });

  assert.deepEqual(Object.keys(signed).sort(), [
    'challenge',
    'executor',
    'page',
    'protocol',
    'schemaVersion',
    'signature',
  ]);
  assert.equal(signed.schemaVersion, 2);
  assert.equal(signed.protocol, 'disk-guardian.run-event-page.v2');
  assert.equal(signed.challenge, CHALLENGE);
  assert.deepEqual(Object.keys(signed.executor).sort(), [
    'executorId',
    'identityGeneration',
    'journalId',
    'keyId',
    'publicKeyFingerprint',
  ]);
  assert.equal(signed.executor.journalId, identity.journalId);
  assert.equal(signed.executor.executorId, 'guardian.local');
  assert.equal(signed.executor.keyId, identity.active.keyId);
  assert.equal(signed.executor.identityGeneration, 1);
  assert.deepEqual(signed.page, unsigned);
  assert.deepEqual(Object.keys(signed.signature).sort(), ['algorithm', 'value']);
  assert.equal(signed.signature.algorithm, 'Ed25519');
  assert.match(signed.signature.value, /^[A-Za-z0-9+/]+={0,2}$/);
});
