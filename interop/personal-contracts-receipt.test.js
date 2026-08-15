import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

import {
  GuardianExecutionController,
  getCapabilityProfile as getGuardianProfile,
  initializeAuthorityTrust,
  importAuthorizationReceipt,
  resolveGuardianPaths,
  verifyAuthorizationReceipt,
} from '../src/index.js';
import { existsSync } from 'node:fs';

// The wire contract is verified against the real Personal Contracts
// implementation when its sibling checkout exists. Elsewhere (for example CI,
// where only this repository is present) these tests skip explicitly rather
// than fail on the missing module.
const personalContractsUrl = new URL('../../personal-contracts/src/index.js', import.meta.url);
const personalContracts = existsSync(personalContractsUrl) ? await import(personalContractsUrl) : null;
const skipWithoutPersonalContracts = personalContracts
  ? false
  : 'requires the personal-contracts sibling checkout';

const ISSUED_AT = '2026-08-08T10:00:00.000Z';
const NOW = '2026-08-08T10:01:00.000Z';
const EXPIRES_AT = '2026-08-08T11:00:00.000Z';
const guardianProfile = getGuardianProfile('guardian.scan.safe', 1);

let privateKey; let publicKey; let publicKeyFingerprint; let keyId;
let personalContractsProfile; let profileLifecycle; let profileLifecycleDigest;
let lifecycleManifest; let signAuthorizationReceipt;

if (personalContracts) {
  ({ signAuthorizationReceipt } = personalContracts);
  ({ privateKey, publicKey } = generateKeyPairSync('ed25519'));
  publicKeyFingerprint = personalContracts.fingerprintAuthorizationReceiptKey(publicKey);
  keyId = `pc-ed25519-${publicKeyFingerprint.slice(7, 39)}`;
  personalContractsProfile = personalContracts.getCapabilityProfile('guardian.scan.safe', 1);
  profileLifecycle = personalContracts.emptyState().profileLifecycle;
  profileLifecycleDigest = personalContracts.digestProfileLifecycle(profileLifecycle);
  lifecycleManifest = personalContracts.signProfileLifecycleManifest(profileLifecycle, {
    issuerKeyId: keyId,
    publicKeyFingerprint,
    privateKey,
  });
}

function authorization(overrides = {}) {
  return {
    id: 'authorization-cross-project-1',
    contractId: 'guardian-scan-contract-1',
    profile: {
      id: personalContractsProfile.id,
      version: personalContractsProfile.version,
      digest: personalContractsProfile.digest,
    },
    parameters: {
      maxFiles: 1000,
      maxDepth: 8,
      maxDurationMs: 10000,
      topLimit: 20,
    },
    executorId: 'guardian.local',
    expiresAt: EXPIRES_AT,
    issuedBy: 'owner@example.com',
    issuedAt: ISSUED_AT,
    profileLifecycleGeneration: profileLifecycle.generation,
    profileLifecycleDigest,
    status: 'issued',
    progress: 0,
    ...overrides,
  };
}

function sign(source = authorization()) {
  return signAuthorizationReceipt(source, { issuerKeyId: keyId, privateKey });
}

const verification = {
  now: NOW,
  executorId: 'guardian.local',
  trustedIssuers: {
    [keyId]: { publicKey, publicKeyFingerprint },
  },
};

test('Personal Contracts signed scan receipt verifies unchanged in Disk Guardian', { skip: skipWithoutPersonalContracts }, () => {
  assert.equal(personalContractsProfile.digest, guardianProfile.digest);
  const receipt = sign();
  assert.deepEqual(verifyAuthorizationReceipt(receipt, verification), receipt);
  assert.equal(receipt.authorization.status, undefined);
  assert.equal(receipt.authorization.progress, undefined);
});

test('Disk Guardian rejects a signed but uncompiled profile digest', { skip: skipWithoutPersonalContracts }, () => {
  const receipt = sign(authorization({
    profile: {
      ...authorization().profile,
      digest: `sha256:${'0'.repeat(64)}`,
    },
  }));
  assert.throws(
    () => verifyAuthorizationReceipt(receipt, verification),
    /profile digest does not match/i,
  );
});

test('Disk Guardian detects receipt tampering and duplicate import', { skip: skipWithoutPersonalContracts }, () => {
  const receipt = sign();
  const tampered = structuredClone(receipt);
  tampered.authorization.parameters.maxDepth = 7;
  assert.throws(
    () => verifyAuthorizationReceipt(tampered, verification),
    /signature is invalid/i,
  );

  const imported = importAuthorizationReceipt([], receipt, verification);
  assert.throws(
    () => importAuthorizationReceipt(imported, receipt, verification),
    /already present/i,
  );
});

test('Personal Contracts receipt drives one fixed read-only Guardian scan end to end', { skip: skipWithoutPersonalContracts }, async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'guardian-personal-contracts-e2e-'));
  t.after(async () => {
    const { execFile } = await import('node:child_process');
    await new Promise((resolve) => execFile('/usr/bin/trash', [root], () => resolve()));
  });
  const homeDirectory = join(root, 'home');
  await mkdir(join(homeDirectory, 'Library', 'Caches'), { recursive: true });
  await mkdir(join(homeDirectory, 'Downloads'), { recursive: true });
  await mkdir(join(homeDirectory, 'Library', 'Developer', 'Xcode', 'DerivedData'), {
    recursive: true,
  });
  await mkdir(join(homeDirectory, '.Trash'), { recursive: true });
  await writeFile(join(homeDirectory, 'Downloads', 'bounded-fixture.bin'), 'guardian');
  const paths = resolveGuardianPaths({
    homeDirectory,
    dataDirectory: join(root, 'guardian-data'),
  });
  await mkdir(dirname(paths.personalContractsAuthorityPublicKeyPath), {
    recursive: true,
    mode: 0o700,
  });
  await writeFile(
    paths.personalContractsAuthorityPublicKeyPath,
    publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    { mode: 0o600 },
  );
  await initializeAuthorityTrust({
    trustPath: paths.authorityTrustPath,
    activePublicKeyPath: paths.personalContractsAuthorityPublicKeyPath,
    expectedFingerprint: publicKeyFingerprint,
    now: NOW,
  });
  const controller = new GuardianExecutionController({
    paths,
    homeDirectory,
    clock: () => NOW,
  });
  await controller.importProfileLifecycle(lifecycleManifest);
  const receipt = sign(authorization({ id: 'authorization-cross-project-run' }));

  await controller.importReceipt(receipt);
  await controller.startScan(receipt.authorization.id);
  const run = await controller.waitForRun(receipt.authorization.id);
  assert.equal(run.status, 'succeeded');
  assert.equal(run.result.observedBytes, '8');
  assert.match(run.result.reportRef, /^sha256:[0-9a-f]{64}$/);
  const journal = await controller.getRuns();
  assert.equal(journal.runs[0].status, 'succeeded');
  assert.equal(Object.hasOwn(journal.runs[0], 'receiptSignature'), false);
});
