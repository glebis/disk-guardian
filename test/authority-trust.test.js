import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import {
  chmod,
  lstat,
  mkdtemp,
  readFile,
  stat,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import {
  abortAuthorityRotation,
  commitAuthorityRotation,
  getAuthorityTrustStatus,
  initializeAuthorityTrust,
  inspectAuthorityPublicKey,
  loadAuthorityAuditKeyring,
  loadAuthorityTrustRegistry,
  loadTrustedAuthority,
  migrateLegacyAuthorityTrust,
  revokeActiveAuthority,
  stageAuthorityRotation,
} from '../src/authority-trust.js';

const execFile = promisify(execFileCallback);
const T1 = '2026-08-08T10:00:00.000Z';
const T2 = '2026-08-08T10:01:00.000Z';
const T3 = '2026-08-08T10:02:00.000Z';
const T4 = '2026-08-08T10:03:00.000Z';

function keyFixture() {
  const { publicKey } = generateKeyPairSync('ed25519');
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  return inspectAuthorityPublicKey(pem);
}

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-authority-registry-'));
  t.after(() => execFile('/usr/bin/trash', [directory]));
  const trustPath = join(directory, 'authority-trust.json');
  const activePublicKeyPath = join(directory, 'pc-active.pem');
  const legacyPublicKeyPath = join(directory, 'personal-contracts-authority.pem');
  const oldKey = keyFixture();
  const newKey = keyFixture();
  await writeFile(activePublicKeyPath, oldKey.publicKeyPem, { mode: 0o600 });
  return {
    directory,
    trustPath,
    activePublicKeyPath,
    legacyPublicKeyPath,
    oldKey,
    newKey,
  };
}

async function initialize(values) {
  return initializeAuthorityTrust({
    trustPath: values.trustPath,
    activePublicKeyPath: values.activePublicKeyPath,
    expectedFingerprint: values.oldKey.publicKeyFingerprint,
    now: T1,
  });
}

test('initial trust reads the owner-only PC pointer and exposes redacted status', async (t) => {
  const values = await fixture(t);
  await assert.rejects(
    initializeAuthorityTrust({
      trustPath: values.trustPath,
      activePublicKeyPath: values.activePublicKeyPath,
      expectedFingerprint: `sha256:${'0'.repeat(64)}`,
      now: T1,
    }),
    /confirmed fingerprint/,
  );
  const initialized = await initialize(values);
  assert.equal(initialized.registry.generation, 1);
  assert.equal(initialized.registry.events[0].type, 'trust_initialized');
  assert.equal((await stat(values.trustPath)).mode & 0o777, 0o600);

  const trusted = await loadTrustedAuthority({ trustPath: values.trustPath });
  assert.equal(trusted.publicKeyFingerprint, values.oldKey.publicKeyFingerprint);
  const status = await getAuthorityTrustStatus({ trustPath: values.trustPath });
  assert.deepEqual(status, {
    trusted: true,
    state: 'active',
    generation: 1,
    active: {
      keyId: values.oldKey.keyId,
      publicKeyFingerprint: values.oldKey.publicKeyFingerprint,
      state: 'active',
    },
    pending: null,
    retiredKeyCount: 0,
    revokedKeyCount: 0,
  });
  assert.equal(JSON.stringify(status).includes('BEGIN PUBLIC KEY'), false);
  await assert.rejects(initialize(values), /already initialized/);
});

test('rotation is two-phase, pending blocks authority use, and commit checks the PC pointer', async (t) => {
  const values = await fixture(t);
  await initialize(values);
  const staged = await stageAuthorityRotation({
    trustPath: values.trustPath,
    publicKeyPem: values.newKey.publicKeyPem,
    expectedGeneration: 1,
    expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
    expectedNewFingerprint: values.newKey.publicKeyFingerprint,
    now: T2,
  });
  assert.equal(staged.generation, 2);
  assert.equal(staged.pendingKeyId, values.newKey.keyId);
  await assert.rejects(
    loadTrustedAuthority({ trustPath: values.trustPath }),
    /rotation is pending/,
  );
  await assert.rejects(
    commitAuthorityRotation({
      trustPath: values.trustPath,
      activePublicKeyPath: values.activePublicKeyPath,
      expectedGeneration: 2,
      expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
      expectedNewFingerprint: values.newKey.publicKeyFingerprint,
      now: T3,
    }),
    /active pointer does not match/,
  );
  await writeFile(values.activePublicKeyPath, values.newKey.publicKeyPem, { mode: 0o600 });
  const committed = await commitAuthorityRotation({
    trustPath: values.trustPath,
    activePublicKeyPath: values.activePublicKeyPath,
    expectedGeneration: 2,
    expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
    expectedNewFingerprint: values.newKey.publicKeyFingerprint,
    now: T3,
  });
  assert.equal(committed.generation, 3);
  assert.equal(committed.activeKeyId, values.newKey.keyId);
  assert.equal(committed.keys.find(({ keyId }) => keyId === values.oldKey.keyId).state, 'retired');
  assert.equal((await loadTrustedAuthority({ trustPath: values.trustPath })).keyId, values.newKey.keyId);

  const audit = await loadAuthorityAuditKeyring({ trustPath: values.trustPath });
  assert.equal(audit.generation, 3);
  assert.deepEqual(Object.keys(audit.trustedIssuers).sort(), [values.newKey.keyId, values.oldKey.keyId].sort());
});

test('aborting a pending key revokes it and records a bounded non-authorizing reason', async (t) => {
  const values = await fixture(t);
  await initialize(values);
  await stageAuthorityRotation({
    trustPath: values.trustPath,
    publicKeyPem: values.newKey.publicKeyPem,
    expectedGeneration: 1,
    expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
    expectedNewFingerprint: values.newKey.publicKeyFingerprint,
    now: T2,
  });
  const aborted = await abortAuthorityRotation({
    trustPath: values.trustPath,
    expectedGeneration: 2,
    expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
    expectedNewFingerprint: values.newKey.publicKeyFingerprint,
    reason: 'PC rotation was cancelled by the owner',
    now: T3,
  });
  assert.equal(aborted.pendingKeyId, null);
  assert.equal(aborted.keys.find(({ keyId }) => keyId === values.newKey.keyId).state, 'revoked');
  assert.equal(aborted.events.at(-1).type, 'rotation_aborted');
  assert.equal((await loadTrustedAuthority({ trustPath: values.trustPath })).keyId, values.oldKey.keyId);
  await assert.rejects(
    abortAuthorityRotation({
      trustPath: values.trustPath,
      expectedGeneration: 3,
      expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
      expectedNewFingerprint: values.newKey.publicKeyFingerprint,
      reason: 'x'.repeat(201),
      now: T4,
    }),
    /1-200/,
  );
});

test('active revocation is terminal and stale PC pointer cannot silently re-pin', async (t) => {
  const values = await fixture(t);
  await initialize(values);
  const revoked = await revokeActiveAuthority({
    trustPath: values.trustPath,
    expectedGeneration: 1,
    expectedFingerprint: values.oldKey.publicKeyFingerprint,
    reason: 'Authority private key may be compromised',
    now: T2,
  });
  assert.equal(revoked.activeKeyId, null);
  assert.equal(revoked.keys[0].state, 'revoked');
  await assert.rejects(loadTrustedAuthority({ trustPath: values.trustPath }), /trust is revoked/);
  await assert.rejects(initialize(values), /already initialized/);
  await assert.rejects(
    stageAuthorityRotation({
      trustPath: values.trustPath,
      publicKeyPem: values.newKey.publicKeyPem,
      expectedGeneration: 2,
      expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
      expectedNewFingerprint: values.newKey.publicKeyFingerprint,
      now: T3,
    }),
    /cannot stage rotation/,
  );
  assert.equal((await getAuthorityTrustStatus({ trustPath: values.trustPath })).state, 'revoked');
});

test('legacy PEM migration is explicit and preserves the evidence file', async (t) => {
  const values = await fixture(t);
  await writeFile(values.legacyPublicKeyPath, values.oldKey.publicKeyPem, { mode: 0o600 });
  await migrateLegacyAuthorityTrust({
    trustPath: values.trustPath,
    legacyPublicKeyPath: values.legacyPublicKeyPath,
    expectedFingerprint: values.oldKey.publicKeyFingerprint,
    now: T1,
  });
  assert.equal(
    (await loadAuthorityTrustRegistry({ trustPath: values.trustPath })).events[0].type,
    'legacy_migrated',
  );
  assert.equal(await readFile(values.legacyPublicKeyPath, 'utf8'), values.oldKey.publicKeyPem);
});

test('registry rejects generation races, symlinks, permissive files, and corrupt structure', async (t) => {
  const values = await fixture(t);
  await initialize(values);
  const thirdKey = keyFixture();
  const attempts = await Promise.allSettled([
    stageAuthorityRotation({
      trustPath: values.trustPath,
      publicKeyPem: values.newKey.publicKeyPem,
      expectedGeneration: 1,
      expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
      expectedNewFingerprint: values.newKey.publicKeyFingerprint,
      now: T2,
    }),
    stageAuthorityRotation({
      trustPath: values.trustPath,
      publicKeyPem: thirdKey.publicKeyPem,
      expectedGeneration: 1,
      expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
      expectedNewFingerprint: thirdKey.publicKeyFingerprint,
      now: T2,
    }),
  ]);
  assert.equal(attempts.filter(({ status }) => status === 'fulfilled').length, 1);
  assert.equal(attempts.filter(({ status }) => status === 'rejected').length, 1);
  const staleCandidate = keyFixture();
  await assert.rejects(
    stageAuthorityRotation({
      trustPath: values.trustPath,
      publicKeyPem: staleCandidate.publicKeyPem,
      expectedGeneration: 1,
      expectedOldFingerprint: values.oldKey.publicKeyFingerprint,
      expectedNewFingerprint: staleCandidate.publicKeyFingerprint,
      now: T3,
    }),
    /generation conflict/,
  );

  const snapshot = await loadAuthorityTrustRegistry({ trustPath: values.trustPath });
  snapshot.extra = true;
  await writeFile(values.trustPath, `${JSON.stringify(snapshot)}\n`, { mode: 0o600 });
  await assert.rejects(
    loadAuthorityTrustRegistry({ trustPath: values.trustPath }),
    /unknown fields/,
  );

  delete snapshot.extra;
  snapshot.keys.push(structuredClone(snapshot.keys[0]));
  await writeFile(values.trustPath, `${JSON.stringify(snapshot)}\n`, { mode: 0o600 });
  await assert.rejects(
    loadAuthorityTrustRegistry({ trustPath: values.trustPath }),
    /duplicate keys/,
  );

  snapshot.keys.pop();
  snapshot.keys[0].keyId = 'pc-ed25519-mismatched';
  await writeFile(values.trustPath, `${JSON.stringify(snapshot)}\n`, { mode: 0o600 });
  await assert.rejects(
    loadAuthorityTrustRegistry({ trustPath: values.trustPath }),
    /identity does not match/,
  );

  await chmod(values.trustPath, 0o644);
  await assert.rejects(
    loadAuthorityTrustRegistry({ trustPath: values.trustPath }),
    /owner-only regular 0600/,
  );

  const symlinkPath = join(values.directory, 'authority-link.json');
  await symlink(values.trustPath, symlinkPath);
  await assert.rejects(loadAuthorityTrustRegistry({ trustPath: symlinkPath }));
  assert.equal((await lstat(symlinkPath)).isSymbolicLink(), true);
});

test('trust ceremonies reject insecure PC pointers and non-public or noncanonical PEM', async (t) => {
  const values = await fixture(t);
  await chmod(values.activePublicKeyPath, 0o644);
  await assert.rejects(initialize(values), /owner-only regular 0600/);
  await chmod(values.activePublicKeyPath, 0o600);

  const pointerLink = join(values.directory, 'pc-active-link.pem');
  await symlink(values.activePublicKeyPath, pointerLink);
  await assert.rejects(
    initializeAuthorityTrust({
      trustPath: values.trustPath,
      activePublicKeyPath: pointerLink,
      expectedFingerprint: values.oldKey.publicKeyFingerprint,
      now: T1,
    }),
  );

  const privatePair = generateKeyPairSync('ed25519');
  const privatePem = privatePair.privateKey
    .export({ type: 'pkcs8', format: 'pem' })
    .toString();
  await writeFile(values.activePublicKeyPath, privatePem, { mode: 0o600 });
  await assert.rejects(
    initializeAuthorityTrust({
      trustPath: values.trustPath,
      activePublicKeyPath: values.activePublicKeyPath,
      expectedFingerprint: values.oldKey.publicKeyFingerprint,
      now: T1,
    }),
    /public key PEM is invalid/,
  );

  await writeFile(
    values.activePublicKeyPath,
    `${values.oldKey.publicKeyPem}\n`,
    { mode: 0o600 },
  );
  await assert.rejects(
    initializeAuthorityTrust({
      trustPath: values.trustPath,
      activePublicKeyPath: values.activePublicKeyPath,
      expectedFingerprint: values.oldKey.publicKeyFingerprint,
      now: T1,
    }),
    /canonical SPKI|public key PEM is invalid/,
  );
});
