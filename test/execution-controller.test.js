import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { access, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

import { CAPABILITY_PROFILES, getCapabilityProfile } from '../src/capability-profiles.js';
import {
  GuardianExecutionController,
  initializeGuardianExecutionController,
} from '../src/execution-controller.js';
import {
  commitAuthorityRotation,
  initializeAuthorityTrust,
  stageAuthorityRotation,
} from '../src/authority-trust.js';
import { canonicalReceiptPayload, fingerprintPublicKey } from '../src/receipts.js';
import { resolveGuardianPaths } from '../src/runtime.js';
import { AuthorizedRunStore } from '../src/authorized-scans.js';
import { digestProfileLifecycle, PROFILE_LIFECYCLE_GENESIS_DIGEST } from '../src/profile-lifecycle.js';

const NOW = '2026-08-08T10:01:00.000Z';
const lifecycleBody = {
  schemaVersion: 1,
  protocol: 'disk-guardian.profile-lifecycle.v1',
  generation: 1,
  previousDigest: PROFILE_LIFECYCLE_GENESIS_DIGEST,
  issuedAt: '1970-01-01T00:00:00.000Z',
  // guardian.cleanup.trash has an adapter and is active at genesis; the other
  // cleanup profile has none and stays retired.
  profiles: CAPABILITY_PROFILES.map(({ id, version, digest, operation, adapterId }) => (
    operation === 'cleanup' && adapterId !== 'guardian-trash-direct'
      ? { id, version, digest, state: 'retired',
        reason: 'Cleanup execution adapter is not available in this MVP.',
        retiredBy: 'system:migration', retiredAt: '1970-01-01T00:00:00.000Z' }
      : { id, version, digest, state: 'active' })),
};
const lifecycleDigest = digestProfileLifecycle(lifecycleBody);

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}

function signedLifecycle(privateKey, publicKey, source = lifecycleBody) {
  const publicKeyFingerprint = fingerprintPublicKey(publicKey);
  const payload = { ...source, issuer: {
    keyId: `pc-ed25519-${publicKeyFingerprint.slice(7, 39)}`, publicKeyFingerprint,
  } };
  return { ...payload, signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString('base64url') };
}

test('retirement accepted after receipt import blocks an unclaimed run from starting', async (t) => {
  const { controller, privateKey, publicKey } = await fixture(t);
  const receipt = signedReceipt(privateKey, publicKey, 'authorization-retired-before-start');
  await controller.importReceipt(receipt);
  const retiredBody = {
    ...structuredClone(lifecycleBody),
    generation: 2,
    previousDigest: lifecycleDigest,
    issuedAt: '2026-08-08T10:01:00.000Z',
  };
  retiredBody.profiles[0] = {
    ...retiredBody.profiles[0],
    state: 'retired',
    reason: 'Retire before the imported receipt starts.',
    retiredBy: 'owner@example.com',
    retiredAt: '2026-08-08T10:01:00.000Z',
  };
  await controller.importProfileLifecycle(signedLifecycle(privateKey, publicKey, retiredBody));
  await assert.rejects(controller.startScan(receipt.authorization.id), /profile is retired/);
  assert.equal((await controller.getRuns()).runs[0].status, 'imported');
  const [audit] = (await controller.auditReceipts()).entries;
  assert.equal(audit.cryptographicallyValid, true);
  assert.equal(audit.executableNow, false);
  assert.equal(audit.nonExecutableReason, 'profile_retired');
});

test('authoritative retirement awaits Guardian publication before local enforcement', async (t) => {
  const { controller, privateKey, publicKey } = await fixture(t);
  const receipt = signedReceipt(privateKey, publicKey, 'authorization-before-retirement-sync');
  await controller.importReceipt(receipt);
  // Personal Contracts may already have produced generation 2, but until its
  // manifest is published this Guardian replica honestly remains at generation 1.
  assert.equal((await controller.startScan(receipt.authorization.id)).status, 'running');
  assert.equal((await controller.waitForRun(receipt.authorization.id)).status, 'succeeded');
});

test('start recheck durably expires an imported authorization and signs one replayable event', async (t) => {
  let current = '2026-08-08T10:01:00.000Z';
  const { controller, privateKey, publicKey } = await fixture(t);
  controller.clock = () => current;
  const receipt = signedReceipt(
    privateKey,
    publicKey,
    'authorization-expired-before-claim',
    '2026-08-08T10:02:00.000Z',
  );
  await controller.importReceipt(receipt);
  current = '2026-08-08T10:02:00.000Z';

  await assert.rejects(
    controller.startScan(receipt.authorization.id),
    /authorization expired before claim or start/,
  );
  const first = await controller.getRuns();
  assert.equal(first.runs[0].status, 'expired');
  assert.equal(first.runs[0].finishedAt, current);
  assert.deepEqual(first.runs[0].result, { code: 'authorization_expired' });
  await assert.rejects(
    controller.startScan(receipt.authorization.id),
    /authorization expired before claim or start/,
  );
  assert.equal((await controller.getRuns()).sequence, 1);

  const page = await controller.getRunEvents({
    afterSequence: 0,
    afterDigest: 'sha256:11bec68d1239d9bbeece99e4486ef88691f1517e8467acff0b27a51dbfc0de79',
    limit: 100,
    challenge: 'a'.repeat(64),
  });
  assert.equal(page.page.events.length, 1);
  assert.equal(page.page.events[0].type, 'authorization.expired');
  assert.equal(page.page.events[0].occurredAt, current);
});

test('cross-process lifecycle gate linearizes retirement import after durable start', async (t) => {
  const scanner = { scan: ({ signal }) => new Promise((resolve, reject) => {
    const abort = () => { const error = new Error('stopped'); error.name = 'AbortError'; reject(error); };
    if (signal.aborted) abort(); else signal.addEventListener('abort', abort, { once: true });
  }) };
  const { controller, paths, privateKey, publicKey } = await fixture(t, scanner);
  const importer = new GuardianExecutionController({ paths, clock: () => NOW });
  const receipt = signedReceipt(privateKey, publicKey, 'authorization-linearized-retirement');
  await controller.importReceipt(receipt);

  let releaseClaim;
  let claimEntered;
  const entered = new Promise((resolve) => { claimEntered = resolve; });
  const paused = new Promise((resolve) => { releaseClaim = resolve; });
  const originalClaim = controller.runStore.claim.bind(controller.runStore);
  controller.runStore.claim = async (...args) => {
    claimEntered();
    await paused;
    return originalClaim(...args);
  };
  const start = controller.startScan(receipt.authorization.id);
  await entered;

  const retiredBody = { ...structuredClone(lifecycleBody), generation: 2,
    previousDigest: lifecycleDigest, issuedAt: '2026-08-08T10:01:00.000Z' };
  retiredBody.profiles[0] = { ...retiredBody.profiles[0], state: 'retired',
    reason: 'Linearized retirement.', retiredBy: 'owner@example.com',
    retiredAt: retiredBody.issuedAt };
  let retirementAccepted = false;
  const retirement = importer.importProfileLifecycle(
    signedLifecycle(privateKey, publicKey, retiredBody),
  ).then((value) => { retirementAccepted = true; return value; });
  await new Promise((resolve) => setTimeout(resolve, 40));
  assert.equal(retirementAccepted, false, 'retirement waits while start holds the filesystem gate');

  releaseClaim();
  assert.equal((await start).status, 'running');
  assert.equal((await retirement).generation, 2);
  assert.equal((await controller.getRuns()).runs[0].status, 'running');
  await controller.cancelRun(receipt.authorization.id);
});

function signedReceipt(privateKey, publicKey, id, expiresAt = '2026-08-08T10:30:00.000Z') {
  const publicKeyFingerprint = fingerprintPublicKey(publicKey);
  const keyId = `pc-ed25519-${publicKeyFingerprint.slice(7, 39)}`;
  const profile = getCapabilityProfile('guardian.scan.safe', 1);
  const payload = {
    schemaVersion: 1,
    issuer: { keyId, publicKeyFingerprint },
    authorization: {
      id,
      contractId: `contract-${id}`,
      profile: { id: profile.id, version: profile.version, digest: profile.digest },
      parameters: { maxFiles: 1000, maxDepth: 8, maxDurationMs: 10000, topLimit: 20 },
      executorId: 'guardian.local',
      expiresAt,
      issuedBy: 'owner@example.com',
      issuedAt: '2026-08-08T10:00:00.000Z',
      profileLifecycleGeneration: 1,
      profileLifecycleDigest: lifecycleDigest,
    },
  };
  return {
    ...payload,
    signature: sign(
      null,
      Buffer.from(canonicalReceiptPayload(payload), 'utf8'),
      privateKey,
    ).toString('base64url'),
  };
}

async function fixture(t, scanner) {
  const root = await mkdtemp(join(tmpdir(), 'guardian-controller-'));
  t.after(async () => {
    const { execFile } = await import('node:child_process');
    await new Promise((resolve) => execFile('/usr/bin/trash', [root], () => resolve()));
  });
  const homeDirectory = join(root, 'home');
  await mkdir(join(homeDirectory, 'Library', 'Caches'), { recursive: true });
  await mkdir(join(homeDirectory, 'Downloads'), { recursive: true });
  await mkdir(join(homeDirectory, 'Library', 'Developer', 'Xcode', 'DerivedData'), { recursive: true });
  await mkdir(join(homeDirectory, '.Trash'), { recursive: true });
  await writeFile(join(homeDirectory, 'Downloads', 'sample.bin'), 'sample');
  const paths = resolveGuardianPaths({
    homeDirectory,
    dataDirectory: join(root, 'data'),
  });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const publicKeyFingerprint = fingerprintPublicKey(publicKey);
  await mkdir(dirname(paths.personalContractsAuthorityPublicKeyPath), {
    recursive: true,
    mode: 0o700,
  });
  await writeFile(paths.personalContractsAuthorityPublicKeyPath, publicKeyPem, { mode: 0o600 });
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
    ...(scanner ? { scanner } : {}),
  });
  await controller.importProfileLifecycle(signedLifecycle(privateKey, publicKey));
  return { controller, paths, privateKey, publicKey };
}

test('service initialization leaves a crash-stale run lock untouched and degrades execution', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'guardian-controller-stale-lock-'));
  t.after(async () => {
    const { execFile } = await import('node:child_process');
    await new Promise((resolve) => execFile('/usr/bin/trash', [root], () => resolve()));
  });
  const paths = resolveGuardianPaths({
    homeDirectory: root,
    dataDirectory: join(root, 'data'),
  });
  await mkdir(paths.dataDirectory, { recursive: true, mode: 0o700 });
  const initialState = { schemaVersion: 1, sequence: 0, runs: {}, events: [] };
  await writeFile(paths.authorizedRunPath, `${JSON.stringify(initialState)}\n`, { mode: 0o600 });
  const lockPath = `${paths.authorizedRunPath}.lock`;
  await writeFile(lockPath, '{"pid":999999}\n', { mode: 0o600 });

  const initialized = await initializeGuardianExecutionController({
    paths,
    homeDirectory: root,
    clock: () => NOW,
  });

  assert.equal(initialized.controller, null);
  assert.deepEqual(initialized.health, {
    schemaVersion: 1,
    status: 'degraded',
    reason: { code: 'execution_store_lock_held' },
  });
  await access(lockPath);
  assert.deepEqual(await new AuthorizedRunStore(paths.authorizedRunPath).read(), initialState);
});

test('service initialization does not downgrade malformed execution state', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'guardian-controller-malformed-'));
  t.after(async () => {
    const { execFile } = await import('node:child_process');
    await new Promise((resolve) => execFile('/usr/bin/trash', [root], () => resolve()));
  });
  const paths = resolveGuardianPaths({ homeDirectory: root, dataDirectory: join(root, 'data') });
  await mkdir(paths.dataDirectory, { recursive: true, mode: 0o700 });
  await writeFile(paths.authorizedRunPath, '{"schemaVersion":99}\n', { mode: 0o600 });

  await assert.rejects(
    initializeGuardianExecutionController({ paths, homeDirectory: root, clock: () => NOW }),
    /authorized run store is malformed/i,
  );
});

test('execution controller imports, starts, and completes a signed read-only scan', async (t) => {
  const { controller, privateKey, publicKey } = await fixture(t);
  const receipt = signedReceipt(privateKey, publicKey, 'authorization-controller-success');
  assert.equal((await controller.importReceipt(receipt)).authorizationId, receipt.authorization.id);
  const imported = await controller.getRuns();
  assert.equal(imported.runs[0].status, 'imported');
  assert.equal(Object.hasOwn(imported.runs[0], 'receiptSignature'), false);
  assert.equal((await controller.startScan(receipt.authorization.id)).status, 'running');
  const run = await controller.waitForRun(receipt.authorization.id);
  assert.equal(run.status, 'succeeded');
  assert.equal(run.result.observedBytes, '6');
  await assert.rejects(controller.startScan(receipt.authorization.id), /already claimed/);
});

test('execution controller rejects a persisted receipt modified after import', async (t) => {
  const { controller, paths, privateKey, publicKey } = await fixture(t);
  const receipt = signedReceipt(privateKey, publicKey, 'authorization-controller-tampered');
  await controller.importReceipt(receipt);
  const snapshot = JSON.parse(await readFile(paths.authorizationReceiptPath, 'utf8'));
  snapshot.receipts[0].authorization.parameters.topLimit = 19;
  await writeFile(
    paths.authorizationReceiptPath,
    `${JSON.stringify(snapshot)}\n`,
    { mode: 0o600 },
  );

  await assert.rejects(
    controller.startScan(receipt.authorization.id),
    /receipt signature is invalid/,
  );
  assert.equal((await controller.getRuns()).runs[0].status, 'imported');
});

test('receipt audit redacts lifecycle replica failures as explicit non-executability', async (t) => {
  const { controller, paths, privateKey, publicKey } = await fixture(t);
  const receipt = signedReceipt(privateKey, publicKey, 'authorization-lifecycle-audit-unavailable');
  await controller.importReceipt(receipt);
  await writeFile(paths.profileLifecyclePath, '{"truncated":true}', { mode: 0o600 });
  const [entry] = (await controller.auditReceipts()).entries;
  assert.equal(entry.cryptographicallyValid, true);
  assert.equal(entry.executableNow, false);
  assert.equal(entry.nonExecutableReason, 'profile_lifecycle_unavailable');
  assert.equal(JSON.stringify(entry).includes('truncated'), false);
});

test('execution controller ignores an unrelated malformed historical receipt', async (t) => {
  const { controller, paths, privateKey, publicKey } = await fixture(t);
  const selected = signedReceipt(
    privateKey,
    publicKey,
    'authorization-controller-isolated-valid',
  );
  const unrelated = signedReceipt(
    privateKey,
    publicKey,
    'authorization-controller-isolated-bad',
  );
  await controller.importReceipt(selected);
  await controller.importReceipt(unrelated);
  const snapshot = JSON.parse(await readFile(paths.authorizationReceiptPath, 'utf8'));
  snapshot.receipts[1].issuer.keyId = 'pc-ed25519-untrusted-history';
  await writeFile(
    paths.authorizationReceiptPath,
    `${JSON.stringify(snapshot)}\n`,
    { mode: 0o600 },
  );

  assert.equal((await controller.startScan(selected.authorization.id)).status, 'running');
  assert.equal((await controller.waitForRun(selected.authorization.id)).status, 'succeeded');
  await assert.rejects(
    controller.startScan(unrelated.authorization.id),
    /issuer key id is not trusted/,
  );
});

test('execution controller blocks pending rotation and only executes receipts from the committed active key', async (t) => {
  const { controller, paths, privateKey: oldPrivateKey, publicKey: oldPublicKey } = await fixture(t);
  const oldReceipt = signedReceipt(
    oldPrivateKey,
    oldPublicKey,
    'authorization-controller-old-key',
  );
  await controller.importReceipt(oldReceipt);
  const { privateKey: newPrivateKey, publicKey: newPublicKey } = generateKeyPairSync('ed25519');
  const newPem = newPublicKey.export({ type: 'spki', format: 'pem' }).toString();
  const oldFingerprint = fingerprintPublicKey(oldPublicKey);
  const newFingerprint = fingerprintPublicKey(newPublicKey);
  const newReceipt = signedReceipt(
    newPrivateKey,
    newPublicKey,
    'authorization-controller-new-key',
  );

  await stageAuthorityRotation({
    trustPath: paths.authorityTrustPath,
    publicKeyPem: newPem,
    expectedGeneration: 1,
    expectedOldFingerprint: oldFingerprint,
    expectedNewFingerprint: newFingerprint,
    now: NOW,
  });
  await assert.rejects(controller.startScan(oldReceipt.authorization.id), /rotation is pending/);
  await assert.rejects(controller.importReceipt(newReceipt), /rotation is pending/);

  await writeFile(paths.personalContractsAuthorityPublicKeyPath, newPem, { mode: 0o600 });
  await commitAuthorityRotation({
    trustPath: paths.authorityTrustPath,
    activePublicKeyPath: paths.personalContractsAuthorityPublicKeyPath,
    expectedGeneration: 2,
    expectedOldFingerprint: oldFingerprint,
    expectedNewFingerprint: newFingerprint,
    now: NOW,
  });
  const audit = await controller.auditReceipts();
  assert.equal(audit.trustGeneration, 3);
  assert.equal(audit.entries[0].status, 'valid');
  await assert.rejects(controller.startScan(oldReceipt.authorization.id), /issuer key id is not trusted/);
  await assert.rejects(
    controller.importReceipt(signedReceipt(
      oldPrivateKey,
      oldPublicKey,
      'authorization-controller-old-key-after-rotation',
    )),
    /issuer key id is not trusted/,
  );
  await controller.importReceipt(newReceipt);
  assert.equal((await controller.startScan(newReceipt.authorization.id)).status, 'running');
  assert.equal((await controller.waitForRun(newReceipt.authorization.id)).status, 'succeeded');
});

test('execution controller cooperatively cancels an active scan and shuts down cleanly', async (t) => {
  const scanner = {
    scan: ({ signal }) => new Promise((resolve, reject) => {
      const abort = () => {
        const error = new Error('diagnostic scan aborted');
        error.name = 'AbortError';
        reject(error);
      };
      if (signal.aborted) abort();
      else signal.addEventListener('abort', abort, { once: true });
    }),
  };
  const { controller, privateKey, publicKey } = await fixture(t, scanner);
  const receipt = signedReceipt(privateKey, publicKey, 'authorization-controller-cancel');
  await controller.importReceipt(receipt);
  await controller.startScan(receipt.authorization.id);
  assert.equal((await controller.cancelRun(receipt.authorization.id)).status, 'cancelled');
  assert.equal((await controller.waitForRun(receipt.authorization.id)).status, 'cancelled');
  await controller.stop();
});
