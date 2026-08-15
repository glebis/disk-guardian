import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { existsSync } from 'node:fs';

import { fingerprintPublicKey } from '../src/receipts.js';
import { ProfileLifecycleReplica, digestProfileLifecycle } from '../src/profile-lifecycle.js';

// The signed lifecycle history is produced by the real Personal Contracts
// kernel when its sibling checkout exists; elsewhere (for example CI, where
// only this repository is present) this test skips explicitly.
const personalContractsUrl = new URL('../../personal-contracts/src/index.js', import.meta.url);
const personalContracts = existsSync(personalContractsUrl) ? await import(personalContractsUrl) : null;
const skipWithoutPersonalContracts = personalContracts
  ? false
  : 'requires the personal-contracts sibling checkout';

function signer() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicKeyFingerprint = fingerprintPublicKey(publicKey);
  return {
    privateKey, publicKey, publicKeyFingerprint,
    keyId: `pc-ed25519-${publicKeyFingerprint.slice(7, 39)}`,
  };
}

test('verified lifecycle replica is contiguous and retirement blocks only the exact current identity', { skip: skipWithoutPersonalContracts }, async (t) => {
  const {
    emptyState, execute, getCapabilityProfile, signProfileLifecycleManifest,
  } = personalContracts;
  const root = await mkdtemp(join(tmpdir(), 'guardian-lifecycle-'));
  t.after(async () => {
    const { execFile } = await import('node:child_process');
    await new Promise((resolve) => execFile('/usr/bin/trash', [root], () => resolve()));
  });
  const path = join(root, 'profile-lifecycle.json');
  const replica = new ProfileLifecycleReplica(path);
  const authority = signer();
  const trustedIssuers = { [authority.keyId]: {
    publicKey: authority.publicKey, publicKeyFingerprint: authority.publicKeyFingerprint,
  } };
  const initial = emptyState();
  const manifest1 = signProfileLifecycleManifest(initial.profileLifecycle, {
    issuerKeyId: authority.keyId,
    publicKeyFingerprint: authority.publicKeyFingerprint,
    privateKey: authority.privateKey,
  });
  const accepted1 = await replica.import(manifest1, authority, trustedIssuers);
  assert.equal(accepted1.manifest.generation, 1);
  assert.equal((await replica.import(manifest1, authority, trustedIssuers)).digest, accepted1.digest);

  const scan = getCapabilityProfile('guardian.scan.safe', 1);
  const retired = execute(initial, {
    type: 'retireCapabilityProfile',
    profile: { id: scan.id, version: scan.version, digest: scan.digest },
    expectedGeneration: 1,
    reason: 'Retire the exact scan profile.',
  }, { actor: 'owner@example.com', now: '2026-08-08T10:00:00.000Z' });
  assert.equal(retired.decision.outcome, 'allow');
  const manifest2 = signProfileLifecycleManifest(retired.state.profileLifecycle, {
    issuerKeyId: authority.keyId,
    publicKeyFingerprint: authority.publicKeyFingerprint,
    privateKey: authority.privateKey,
  });
  const fresh = new ProfileLifecycleReplica(join(root, 'fresh-profile-lifecycle.json'));
  await fresh.import(manifest1, authority, trustedIssuers);
  await fresh.import(manifest2, authority, trustedIssuers);
  assert.equal((await fresh.executionState(1, accepted1.digest, scan, trustedIssuers)).state, 'retired',
    'a fresh Guardian can replay signed history through the retired head');
  await replica.import(manifest2, authority, trustedIssuers);
  const scanState = await replica.executionState(1, accepted1.digest, scan, trustedIssuers);
  assert.equal(scanState.executableNow, false);
  assert.equal(scanState.state, 'retired');

  await replica.import(manifest1, authority, trustedIssuers);
  await replica.import(manifest2, authority, trustedIssuers);
  const fork = signProfileLifecycleManifest({
    ...initial.profileLifecycle,
    issuedAt: '1970-01-01T00:00:00.001Z',
  }, {
    issuerKeyId: authority.keyId,
    publicKeyFingerprint: authority.publicKeyFingerprint,
    privateKey: authority.privateKey,
  });
  await assert.rejects(replica.import(fork, authority, trustedIssuers), /rollback|fork/);
  const other = signer();
  const wrongKeyManifest = signProfileLifecycleManifest(retired.state.profileLifecycle, {
    issuerKeyId: other.keyId,
    publicKeyFingerprint: other.publicKeyFingerprint,
    privateKey: other.privateKey,
  });
  await assert.rejects(replica.import(wrongKeyManifest, authority, trustedIssuers), /current active authority/);

  const reactivated = structuredClone(retired.state.profileLifecycle);
  reactivated.generation = 3;
  reactivated.previousDigest = digestProfileLifecycle(manifest2);
  reactivated.issuedAt = '2026-08-08T10:02:00.000Z';
  for (const field of ['reason', 'retiredBy', 'retiredAt']) delete reactivated.profiles[0][field];
  reactivated.profiles[0].state = 'active';
  await assert.rejects(replica.import(signProfileLifecycleManifest(reactivated, {
    issuerKeyId: authority.keyId, publicKeyFingerprint: authority.publicKeyFingerprint,
    privateKey: authority.privateKey,
  }), authority, trustedIssuers), /active-to-retired/);

  const unsafeBootstrap = structuredClone(initial.profileLifecycle);
  for (const field of ['reason', 'retiredBy', 'retiredAt']) delete unsafeBootstrap.profiles[1][field];
  unsafeBootstrap.profiles[1].state = 'active';
  const unsafeReplica = new ProfileLifecycleReplica(join(root, 'unsafe-profile-lifecycle.json'));
  await assert.rejects(unsafeReplica.import(signProfileLifecycleManifest(unsafeBootstrap, {
    issuerKeyId: authority.keyId, publicKeyFingerprint: authority.publicKeyFingerprint,
    privateKey: authority.privateKey,
  }), authority, trustedIssuers), /safe compiled bootstrap/);

  const stored = JSON.parse(await readFile(path, 'utf8'));
  stored.history[0].digest = `sha256:${'f'.repeat(64)}`;
  await writeFile(path, `${JSON.stringify(stored)}\n`, { mode: 0o600 });
  await assert.rejects(replica.read(trustedIssuers), /digest|contiguous/);
});

test('a pre-registry-growth replica accepts the exact introduction of the next compiled profile', { skip: skipWithoutPersonalContracts }, async (t) => {
  const {
    emptyState, execute, getCapabilityProfile, signProfileLifecycleManifest,
  } = personalContracts;
  const root = await mkdtemp(join(tmpdir(), 'guardian-lifecycle-intro-'));
  t.after(async () => {
    const { execFile } = await import('node:child_process');
    await new Promise((resolve) => execFile('/usr/bin/trash', [root], () => resolve()));
  });
  const replica = new ProfileLifecycleReplica(join(root, 'profile-lifecycle.json'));
  const authority = signer();
  const trustedIssuers = { [authority.keyId]: {
    publicKey: authority.publicKey, publicKeyFingerprint: authority.publicKeyFingerprint,
  } };
  const sign = (lifecycle) => signProfileLifecycleManifest(lifecycle, {
    issuerKeyId: authority.keyId,
    publicKeyFingerprint: authority.publicKeyFingerprint,
    privateKey: authority.privateKey,
  });

  // Genesis predates the registry growth: a prefix without guardian.cleanup.trash.
  const prefix = emptyState();
  prefix.profileLifecycle.profiles = prefix.profileLifecycle.profiles.slice(0, 2);
  const accepted1 = await replica.import(sign(prefix.profileLifecycle), authority, trustedIssuers);
  assert.equal(accepted1.manifest.generation, 1);

  const trash = getCapabilityProfile('guardian.cleanup.trash', 1);
  const introduced = execute(prefix, {
    type: 'introduceCapabilityProfile',
    profile: { id: trash.id, version: trash.version, digest: trash.digest },
    expectedGeneration: 1,
  }, { actor: 'owner@example.com', now: '2026-08-15T10:00:00.000Z' });
  assert.equal(introduced.decision.outcome, 'allow');
  const accepted2 = await replica.import(
    sign(introduced.state.profileLifecycle), authority, trustedIssuers);
  assert.equal(accepted2.manifest.generation, 2);

  const state = await replica.executionState(1, accepted1.digest, trash, trustedIssuers);
  assert.equal(state.state, 'active');
  assert.equal(state.executableNow, true);
  assert.equal(state.generation, 2);

  // Exact replay of the introduction is idempotent.
  assert.equal(
    (await replica.import(sign(introduced.state.profileLifecycle), authority, trustedIssuers)).digest,
    accepted2.digest,
  );

  // Negative transitions are checked on fresh replicas so they reach the
  // transition rule rather than the earlier fork rejection.
  const freshReplica = async (name) => {
    const instance = new ProfileLifecycleReplica(join(root, name));
    await instance.import(sign(prefix.profileLifecycle), authority, trustedIssuers);
    return instance;
  };

  // A forged introduction whose appended entry is retired instead of carrying
  // the bootstrap state is rejected.
  const forged = structuredClone(prefix.profileLifecycle);
  forged.profiles.push({
    id: trash.id, version: trash.version, digest: trash.digest, state: 'retired',
    reason: 'Cleanup execution adapter is not available in this MVP.',
    retiredBy: 'system:migration', retiredAt: '1970-01-01T00:00:00.000Z',
  });
  forged.generation = 2;
  forged.previousDigest = accepted1.digest;
  forged.issuedAt = '2026-08-15T10:05:00.000Z';
  await assert.rejects(
    (await freshReplica('forged.json')).import(sign(forged), authority, trustedIssuers),
    /introduction/,
  );

  // An introduction that rewrites an existing entry while appending is rejected.
  const rewritten = structuredClone(introduced.state.profileLifecycle);
  Object.assign(rewritten.profiles[0], {
    state: 'retired', reason: 'sneaky',
    retiredBy: 'owner@example.com', retiredAt: '2026-08-15T10:00:00.000Z',
  });
  await assert.rejects(
    (await freshReplica('rewritten.json')).import(sign(rewritten), authority, trustedIssuers),
    /introduction/,
  );
});
