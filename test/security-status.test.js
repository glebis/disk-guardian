import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { getGuardianSecurityStatus } from '../src/security-status.js';

const fingerprint = (character) => `sha256:${character.repeat(64)}`;

test('security status reads missing state without initializing or mutating anything', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'guardian-security-status-'));
  t.after(async () => {
    const { execFile } = await import('node:child_process');
    await new Promise((resolve, reject) => execFile('/usr/bin/trash', [root], (error) => (
      error ? reject(error) : resolve()
    )));
  });
  const paths = {
    authorityTrustPath: join(root, 'authority-trust.json'),
    executorIdentityPath: join(root, 'executor-identity.json'),
    profileLifecyclePath: join(root, 'profile-lifecycle.json'),
  };
  const before = await readdir(root);

  const status = await getGuardianSecurityStatus({
    paths,
    executionHealth: { schemaVersion: 1, status: 'available' },
  });

  assert.deepEqual(status.personalContractsAuthority, { status: 'uninitialized' });
  assert.deepEqual(status.executorIdentity, { status: 'uninitialized' });
  assert.deepEqual(status.profileLifecycle, { status: 'uninitialized' });
  assert.deepEqual(await readdir(root), before);
});

test('security status leaves corrupt subsystem files byte-for-byte unchanged', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'guardian-security-corrupt-'));
  t.after(async () => {
    const { execFile } = await import('node:child_process');
    await new Promise((resolve, reject) => execFile('/usr/bin/trash', [root], (error) => (
      error ? reject(error) : resolve()
    )));
  });
  const paths = {
    authorityTrustPath: join(root, 'authority-trust.json'),
    executorIdentityPath: join(root, 'executor-identity.json'),
    profileLifecyclePath: join(root, 'profile-lifecycle.json'),
  };
  await Promise.all(Object.values(paths).map((path, index) => (
    writeFile(path, `corrupt-${index}\n`, { mode: 0o600 })
  )));
  const before = await Promise.all(Object.values(paths).map(async (path) => ({
    bytes: await readFile(path),
    metadata: await stat(path),
  })));

  const status = await getGuardianSecurityStatus({
    paths,
    executionHealth: { schemaVersion: 1, status: 'available' },
  });

  assert.deepEqual(status.personalContractsAuthority, {
    status: 'unavailable', code: 'authority_trust_unavailable',
  });
  assert.deepEqual(status.executorIdentity, {
    status: 'unavailable', code: 'executor_identity_unavailable',
  });
  assert.deepEqual(status.profileLifecycle, {
    status: 'unavailable', code: 'profile_lifecycle_unavailable',
  });
  const after = await Promise.all(Object.values(paths).map(async (path) => ({
    bytes: await readFile(path),
    metadata: await stat(path),
  })));
  for (let index = 0; index < before.length; index += 1) {
    assert.deepEqual(after[index].bytes, before[index].bytes);
    assert.equal(after[index].metadata.mode, before[index].metadata.mode);
    assert.equal(after[index].metadata.size, before[index].metadata.size);
    assert.equal(after[index].metadata.mtimeMs, before[index].metadata.mtimeMs);
  }
});

test('security status exposes bounded Guardian-reported facts without key material', async () => {
  const status = await getGuardianSecurityStatus({
    paths: {
      authorityTrustPath: '/not-read/authority.json',
      executorIdentityPath: '/not-read/executor.json',
      profileLifecyclePath: '/not-read/lifecycle.json',
    },
    executionHealth: { schemaVersion: 1, status: 'available' },
    readers: {
      getAuthorityTrustStatus: async () => ({
        trusted: true,
        state: 'active',
        generation: 4,
        active: { keyId: 'pc-key', publicKeyFingerprint: fingerprint('a'), state: 'active' },
        pending: null,
        retiredKeyCount: 2,
        revokedKeyCount: 1,
        publicKeyPem: 'MUST NOT LEAK',
      }),
      getExecutorIdentityStatus: async () => ({
        schemaVersion: 1,
        generation: 3,
        executorId: 'guardian.local',
        journalId: 'MUST NOT LEAK',
        active: {
          keyId: 'guardian-key',
          publicKeyFingerprint: fingerprint('b'),
          publicKeyPem: 'MUST NOT LEAK',
          state: 'active',
        },
        pending: null,
        privateKeyPem: 'MUST NOT LEAK',
      }),
      loadAuthorityAuditKeyring: async () => ({
        generation: 4,
        trustedIssuers: { 'pc-key': { publicKey: 'MUST NOT LEAK' } },
      }),
      readProfileLifecycle: async () => ({
        history: [{
          digest: fingerprint('c'),
          manifest: {
            generation: 7,
            profiles: [
              { id: 'guardian.safe-scan', version: 1, digest: fingerprint('d'), state: 'active' },
              { id: 'guardian.cleanup', version: 1, digest: fingerprint('e'), state: 'retired' },
            ],
          },
        }],
      }),
    },
  });

  assert.deepEqual(status, {
    schemaVersion: 1,
    reportedBy: 'disk-guardian',
    execution: { status: 'available' },
    personalContractsAuthority: {
      status: 'active',
      generation: 4,
      activeKey: { keyId: 'pc-key', publicKeyFingerprint: fingerprint('a') },
      pendingKey: null,
      retiredKeyCount: 2,
      revokedKeyCount: 1,
    },
    executorIdentity: {
      status: 'active',
      generation: 3,
      executorId: 'guardian.local',
      activeKey: { keyId: 'guardian-key', publicKeyFingerprint: fingerprint('b') },
      pendingKey: null,
    },
    profileLifecycle: {
      status: 'available',
      head: { generation: 7, digest: fingerprint('c') },
      activeProfileCount: 1,
      retiredProfileCount: 1,
    },
  });
  assert.doesNotMatch(JSON.stringify(status), /PEM|MUST NOT LEAK|journal/i);
});

test('security status isolates missing and malformed subsystems with stable generic codes', async () => {
  const calls = [];
  const status = await getGuardianSecurityStatus({
    paths: {
      authorityTrustPath: '/not-read/authority.json',
      executorIdentityPath: '/not-read/executor.json',
      profileLifecyclePath: '/not-read/lifecycle.json',
    },
    executionHealth: undefined,
    readers: {
      getAuthorityTrustStatus: async () => {
        calls.push('authority');
        throw new SyntaxError('/Users/alice/private malformed JSON');
      },
      getExecutorIdentityStatus: async () => {
        calls.push('executor');
        return null;
      },
      loadAuthorityAuditKeyring: async () => {
        calls.push('keyring');
        throw new Error('raw trust failure');
      },
      readProfileLifecycle: async () => {
        calls.push('lifecycle');
        throw new Error('must not be reached without validated trust');
      },
    },
  });

  assert.deepEqual(status, {
    schemaVersion: 1,
    reportedBy: 'disk-guardian',
    execution: { status: 'unavailable', code: 'execution_health_unavailable' },
    personalContractsAuthority: { status: 'unavailable', code: 'authority_trust_unavailable' },
    executorIdentity: { status: 'uninitialized' },
    profileLifecycle: { status: 'unavailable', code: 'profile_lifecycle_unavailable' },
  });
  assert.deepEqual(calls, ['authority', 'executor', 'keyring']);
  assert.doesNotMatch(JSON.stringify(status), /alice|private|raw|reason/i);
});

test('security status reports pending/revoked state without claiming Personal Contracts trust', async () => {
  const status = await getGuardianSecurityStatus({
    paths: { authorityTrustPath: 'a', executorIdentityPath: 'e', profileLifecyclePath: 'p' },
    executionHealth: {
      schemaVersion: 1,
      status: 'degraded',
      reason: { code: 'execution_store_lock_held' },
    },
    readers: {
      getAuthorityTrustStatus: async () => ({
        trusted: false,
        state: 'pending_rotation',
        generation: 2,
        active: { keyId: 'old', publicKeyFingerprint: fingerprint('1'), state: 'active' },
        pending: { keyId: 'new', publicKeyFingerprint: fingerprint('2'), state: 'pending' },
        retiredKeyCount: 0,
        revokedKeyCount: 0,
      }),
      getExecutorIdentityStatus: async () => ({
        schemaVersion: 1,
        generation: 5,
        executorId: 'guardian.local',
        journalId: 'hidden',
        active: null,
        pending: null,
      }),
      loadAuthorityAuditKeyring: async () => ({ generation: 2, trustedIssuers: {} }),
      readProfileLifecycle: async () => null,
    },
  });

  assert.equal(status.execution.status, 'degraded');
  assert.equal(status.execution.code, 'execution_store_lock_held');
  assert.equal(status.personalContractsAuthority.status, 'pending_rotation');
  assert.equal(status.executorIdentity.status, 'revoked');
  assert.deepEqual(status.profileLifecycle, { status: 'uninitialized' });
  assert.equal('personalContractsCursor' in status, false);
});
