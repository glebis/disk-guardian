import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import {
  chmod,
  lstat,
  mkdtemp,
  readFile,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { AuthorizationReceiptStore } from '../src/authorization-store.js';
import { getCapabilityProfile } from '../src/capability-profiles.js';
import {
  canonicalReceiptPayload,
  fingerprintPublicKey,
} from '../src/receipts.js';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const publicKeyFingerprint = fingerprintPublicKey(publicKey);
const keyId = `pc-ed25519-${publicKeyFingerprint.slice(7, 39)}`;
const profile = getCapabilityProfile('guardian.scan.safe', 1);

function signedReceipt(id = 'authorization-store-1') {
  const receipt = {
    schemaVersion: 1,
    issuer: { keyId, publicKeyFingerprint },
    authorization: {
      id,
      contractId: 'contract-store-1',
      profile: { id: profile.id, version: profile.version, digest: profile.digest },
      parameters: {
        maxFiles: 1000,
        maxDepth: 8,
        maxDurationMs: 10000,
        topLimit: 20,
      },
      executorId: 'guardian.local',
      expiresAt: '2026-08-08T11:00:00.000Z',
      issuedBy: 'owner@example.com',
      issuedAt: '2026-08-08T10:00:00.000Z',
      profileLifecycleGeneration: 1,
      profileLifecycleDigest: `sha256:${'c'.repeat(64)}`,
    },
  };
  return {
    ...receipt,
    signature: sign(
      null,
      Buffer.from(canonicalReceiptPayload(receipt), 'utf8'),
      privateKey,
    ).toString('base64url'),
  };
}

const options = {
  now: '2026-08-08T10:01:00.000Z',
  executorId: 'guardian.local',
  trustedIssuers: {
    [keyId]: { publicKey, publicKeyFingerprint },
  },
};

test('receipt store imports once atomically with owner-only permissions', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-store-'));
  const path = join(directory, 'state', 'receipts.json');
  const store = new AuthorizationReceiptStore(path);
  const receipt = signedReceipt();

  assert.deepEqual(await store.import(receipt, options), {
    receipt,
    alreadyPresent: false,
  });
  const snapshot = await store.read();
  assert.deepEqual(snapshot.receipts, [receipt]);
  assert.deepEqual((await store.readVerified(options)).receipts, [receipt]);
  assert.equal((await lstat(path)).mode & 0o777, 0o600);
  assert.equal((await lstat(join(directory, 'state'))).mode & 0o777, 0o700);
  assert.deepEqual(await store.import(receipt, options), {
    receipt,
    alreadyPresent: true,
  });
  assert.deepEqual((await store.read()).receipts, [receipt]);
});

test('receipt store rejects a valid same-id receipt with different signed terms', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-mismatch-'));
  const path = join(directory, 'receipts.json');
  const store = new AuthorizationReceiptStore(path);
  const first = signedReceipt('authorization-mismatch');
  await store.import(first, options);

  const changed = signedReceipt('authorization-mismatch');
  changed.authorization.parameters.maxFiles = 999;
  changed.signature = sign(
    null,
    Buffer.from(canonicalReceiptPayload({
      schemaVersion: changed.schemaVersion,
      issuer: changed.issuer,
      authorization: changed.authorization,
    }), 'utf8'),
    privateKey,
  ).toString('base64url');

  await assert.rejects(
    store.import(changed, options),
    /already present with a different receipt/,
  );
  assert.deepEqual((await store.read()).receipts, [first]);
});

test('receipt store re-verifies persisted receipts before execution use', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-reverify-'));
  const path = join(directory, 'receipts.json');
  const store = new AuthorizationReceiptStore(path);
  await store.import(signedReceipt('authorization-reverify'), options);

  const snapshot = JSON.parse(await readFile(path, 'utf8'));
  snapshot.receipts[0].authorization.parameters.maxFiles = 999;
  await writeFile(path, `${JSON.stringify(snapshot)}\n`, { mode: 0o600 });

  await assert.rejects(store.readVerified(options), /receipt signature is invalid/);
});

test('execution read isolates a selected valid receipt from an unrelated bad receipt', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-isolation-'));
  const path = join(directory, 'receipts.json');
  const store = new AuthorizationReceiptStore(path);
  const selected = signedReceipt('authorization-selected-valid');
  await store.import(selected, options);
  await store.import(signedReceipt('authorization-unrelated-bad'), options);

  const snapshot = JSON.parse(await readFile(path, 'utf8'));
  delete snapshot.receipts[1].signature;
  await writeFile(path, `${JSON.stringify(snapshot)}\n`, { mode: 0o600 });

  assert.deepEqual(
    await store.readForExecution(selected.authorization.id, options),
    selected,
  );
  await assert.rejects(store.readVerified(options), /missing or unknown fields/);
});

test('execution read rejects an absent id and every selected receipt trust failure', async (t) => {
  const failures = [
    {
      name: 'tampering',
      mutate: (receipt) => { receipt.authorization.parameters.maxFiles = 999; },
      expected: /receipt signature is invalid/,
    },
    {
      name: 'issuer',
      mutate: (receipt) => { receipt.issuer.keyId = 'pc-ed25519-untrusted'; },
      expected: /issuer key id is not trusted/,
    },
    {
      name: 'profile',
      mutate: (receipt) => {
        receipt.authorization.profile.digest = `sha256:${'0'.repeat(64)}`;
      },
      expected: /profile digest does not match/,
    },
    {
      name: 'executor',
      mutate: (receipt) => { receipt.authorization.executorId = 'guardian.other'; },
      expected: /different executor/,
    },
    {
      name: 'expiry',
      mutate: (receipt) => { receipt.authorization.expiresAt = options.now; },
      expected: /authorization has expired/,
    },
  ];

  for (const failure of failures) {
    await t.test(failure.name, async () => {
      const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-selected-bad-'));
      const path = join(directory, 'receipts.json');
      const store = new AuthorizationReceiptStore(path);
      const receipt = signedReceipt(`authorization-selected-${failure.name}`);
      await store.import(receipt, options);
      const snapshot = JSON.parse(await readFile(path, 'utf8'));
      failure.mutate(snapshot.receipts[0]);
      await writeFile(path, `${JSON.stringify(snapshot)}\n`, { mode: 0o600 });
      await assert.rejects(
        store.readForExecution(receipt.authorization.id, options),
        failure.expected,
      );
    });
  }

  const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-absent-'));
  const store = new AuthorizationReceiptStore(join(directory, 'receipts.json'));
  await assert.rejects(
    store.readForExecution('authorization-not-present', options),
    /was not found/,
  );
  await assert.rejects(
    store.readForExecution('not valid!', options),
    /authorizationId is invalid/,
  );
});

test('receipt audit isolates failures, bounds errors, and returns defensive clones', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-audit-'));
  const path = join(directory, 'receipts.json');
  const store = new AuthorizationReceiptStore(path);
  const valid = signedReceipt('authorization-audit-valid');
  await store.import(valid, options);
  await store.import(signedReceipt('authorization-audit-invalid'), options);
  assert.equal((await store.audit({ ...options, now: '2026-08-08T11:00:00.000Z' })).entries[0].status,
    'valid', 'expiry changes executability, not cryptographic validity');

  const snapshot = JSON.parse(await readFile(path, 'utf8'));
  snapshot.receipts[1].authorization.parameters.maxFiles = 999;
  await writeFile(path, `${JSON.stringify(snapshot)}\n`, { mode: 0o600 });

  const audit = await store.audit(options);
  assert.deepEqual(audit.entries.map(({ authorizationId, status }) => ({
    authorizationId,
    status,
  })), [
    { authorizationId: 'authorization-audit-valid', status: 'valid' },
    { authorizationId: 'authorization-audit-invalid', status: 'invalid' },
  ]);
  assert.deepEqual(audit.entries[0].receipt, valid);
  assert.equal(Object.hasOwn(audit.entries[1], 'receipt'), false);
  assert.equal(audit.entries[1].error.type, 'validation_error');
  assert.match(audit.entries[1].error.message, /receipt signature is invalid/);
  assert.ok(audit.entries[1].error.message.length <= 200);

  audit.entries[0].receipt.authorization.parameters.maxFiles = 1;
  audit.entries[1].error.message = 'changed';
  const repeated = await store.audit(options);
  assert.equal(repeated.entries[0].receipt.authorization.parameters.maxFiles, 1000);
  assert.match(repeated.entries[1].error.message, /receipt signature is invalid/);

  const selected = await store.readForExecution(valid.authorization.id, options);
  selected.authorization.parameters.maxFiles = 1;
  assert.equal(
    (await store.readForExecution(valid.authorization.id, options))
      .authorization.parameters.maxFiles,
    1000,
  );
  await assert.rejects(
    store.readForExecution('authorization-audit-invalid', options),
    /receipt signature is invalid/,
  );
});

test('selected execution and audit retain strict outer duplicate-id validation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-outer-schema-'));
  const path = join(directory, 'receipts.json');
  const store = new AuthorizationReceiptStore(path);
  const receipt = signedReceipt('authorization-duplicate-outer');
  await writeFile(path, `${JSON.stringify({
    schemaVersion: 1,
    receipts: [receipt, receipt],
  })}\n`, { mode: 0o600 });

  await assert.rejects(
    store.readForExecution(receipt.authorization.id, options),
    /invalid or duplicate ids/,
  );
  await assert.rejects(store.audit(options), /invalid or duplicate ids/);
});

test('concurrent exact duplicate import is idempotent and leaves one durable receipt', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-race-'));
  const path = join(directory, 'receipts.json');
  const first = new AuthorizationReceiptStore(path);
  const second = new AuthorizationReceiptStore(path);
  const receipt = signedReceipt('authorization-race');

  const results = await Promise.allSettled([
    first.import(receipt, options),
    second.import(receipt, options),
  ]);
  assert.equal(results.filter(({ status }) => status === 'fulfilled').length, 2);
  assert.deepEqual(
    results
      .filter(({ status }) => status === 'fulfilled')
      .map(({ value }) => value.alreadyPresent)
      .sort(),
    [false, true],
  );
  assert.equal((await first.read()).receipts.length, 1);
});

test('receipt store rejects permissive files and symlink substitution', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'guardian-receipt-security-'));
  const path = join(directory, 'receipts.json');
  const store = new AuthorizationReceiptStore(path);
  await store.import(signedReceipt('authorization-security'), options);

  await chmod(path, 0o644);
  await assert.rejects(store.read(), /owner-only regular 0600/);
  await chmod(path, 0o600);

  const aliasPath = join(directory, 'receipts-alias.json');
  await symlink(path, aliasPath);
  await assert.rejects(
    new AuthorizationReceiptStore(aliasPath).read(),
    (error) => ['ELOOP', 'EMLINK'].includes(error?.code),
  );
});
