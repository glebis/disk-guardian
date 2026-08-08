import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';

import { getCapabilityProfile } from '../src/capability-profiles.js';
import {
  canonicalReceiptPayload,
  fingerprintPublicKey,
  importAuthorizationReceipt,
  verifyAuthorizationReceipt,
} from '../src/receipts.js';

const ISSUED_AT = '2026-08-08T08:00:00.000Z';
const NOW = '2026-08-08T08:01:00.000Z';
const EXPIRES_AT = '2026-08-08T09:00:00.000Z';
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const { publicKey: otherPublicKey } = generateKeyPairSync('ed25519');
const fingerprint = fingerprintPublicKey(publicKey);
const keyId = `pc-ed25519-${fingerprint.slice('sha256:'.length, 'sha256:'.length + 32)}`;
const trustedIssuers = { [keyId]: { publicKey, publicKeyFingerprint: fingerprint } };

function sha256(value) {
  return `sha256:${createHash('sha256').update(value).digest('hex')}`;
}

function unsignedReceipt(operation = 'scan') {
  const profile = getCapabilityProfile(`guardian.${operation}.safe`, 1);
  const parameters = operation === 'scan'
    ? { maxFiles: 1000, maxDepth: 8, maxDurationMs: 10000, topLimit: 20 }
    : { maxEntries: 200 };
  return {
    schemaVersion: 1,
    issuer: { keyId, publicKeyFingerprint: fingerprint },
    authorization: {
      id: `authorization-${operation}`,
      contractId: 'personal-contract-1',
      profile: { id: profile.id, version: profile.version, digest: profile.digest },
      parameters,
      executorId: 'guardian-local',
      expiresAt: EXPIRES_AT,
      issuedBy: 'gleb@example.com',
      issuedAt: ISSUED_AT,
      profileLifecycleGeneration: 1,
      profileLifecycleDigest: `sha256:${'c'.repeat(64)}`,
      ...(operation === 'cleanup' ? {
        previewRef: sha256('preview reference'),
        previewDigest: sha256('preview contents'),
        estimatedBytes: '2000000000',
      } : {}),
    },
  };
}

function signedReceipt(operation = 'scan', mutate) {
  const receipt = unsignedReceipt(operation);
  mutate?.(receipt);
  receipt.signature = sign(
    null,
    Buffer.from(canonicalReceiptPayload(receipt), 'utf8'),
    privateKey,
  ).toString('base64url');
  return receipt;
}

const options = { now: NOW, executorId: 'guardian-local', trustedIssuers };

test('verifies Ed25519 receipts and imports without mutating the existing registry', () => {
  const receipt = signedReceipt();
  const existing = [];
  const imported = importAuthorizationReceipt(existing, receipt, options);

  assert.deepEqual(existing, []);
  assert.deepEqual(imported, [receipt]);
  assert.notEqual(imported[0], receipt);
  assert.deepEqual(verifyAuthorizationReceipt(receipt, options), receipt);
  assert.match(fingerprint, /^sha256:[0-9a-f]{64}$/);
});

test('accepts cleanup receipts bound to preview evidence and decimal byte estimates', () => {
  assert.deepEqual(verifyAuthorizationReceipt(signedReceipt('cleanup'), options).authorization, {
    ...unsignedReceipt('cleanup').authorization,
  });
});

test('strictly rejects missing and unknown receipt fields', () => {
  const missing = signedReceipt();
  delete missing.authorization.issuedBy;
  assert.throws(() => verifyAuthorizationReceipt(missing, options), /missing or unknown fields/i);

  const topUnknown = signedReceipt();
  topUnknown.extra = true;
  assert.throws(() => verifyAuthorizationReceipt(topUnknown, options), /missing or unknown fields/i);

  const nestedUnknown = signedReceipt();
  nestedUnknown.authorization.profile.operation = 'scan';
  assert.throws(() => verifyAuthorizationReceipt(nestedUnknown, options), /missing or unknown fields/i);

  for (const [field, value] of [['status', 'issued'], ['progress', 0]]) {
    const mutableState = signedReceipt();
    mutableState.authorization[field] = value;
    assert.throws(() => verifyAuthorizationReceipt(mutableState, options), /missing or unknown fields/i);
  }
});

test('rejects malformed timestamps, expiry, wrong executor, and excessive lifetime', () => {
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt('scan', (value) => {
      value.authorization.issuedAt = '2026-08-08T08:00:00Z';
    }), options),
    /canonical ISO instant/i,
  );
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt(), { ...options, now: EXPIRES_AT }),
    /expired/i,
  );
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt(), { ...options, executorId: 'guardian-other' }),
    /different executor/i,
  );
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt('scan', (value) => {
      value.authorization.expiresAt = '2026-08-08T09:00:00.001Z';
    }), options),
    /capability lifetime/i,
  );
});

test('enforces compiled profile digest and bounded integer parameters', () => {
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt('scan', (value) => {
      value.authorization.profile.digest = `sha256:${'0'.repeat(64)}`;
    }), options),
    /profile digest/i,
  );
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt('scan', (value) => {
      value.authorization.parameters.maxDepth = 2.5;
    }), options),
    /parameters/i,
  );
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt('scan', (value) => {
      value.authorization.parameters.extra = 1;
    }), options),
    /parameters/i,
  );
});

test('rejects cleanup fields on scan and requires all cleanup preview fields', () => {
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt('scan', (value) => {
      value.authorization.previewRef = 'preview-42';
      value.authorization.previewDigest = sha256('preview contents');
      value.authorization.estimatedBytes = '1';
    }), options),
    /scan receipt.*cleanup/i,
  );
  for (const field of ['previewRef', 'previewDigest', 'estimatedBytes']) {
    assert.throws(
      () => verifyAuthorizationReceipt(signedReceipt('cleanup', (value) => {
        delete value.authorization[field];
      }), options),
      /cleanup receipt requires/i,
    );
  }
});

test('rejects noncanonical or excessive cleanup byte estimates', () => {
  for (const estimatedBytes of ['01', '-1', '1.0', 1]) {
    assert.throws(
      () => verifyAuthorizationReceipt(signedReceipt('cleanup', (value) => {
        value.authorization.estimatedBytes = estimatedBytes;
      }), options),
      /canonical decimal byte string/i,
    );
  }
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt('cleanup', (value) => {
      value.authorization.estimatedBytes = '100000000001';
    }), options),
    /exceeds/i,
  );
});

test('rejects untrusted keys, fingerprints, tampering, and malformed signatures', () => {
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt(), {
      ...options,
      trustedIssuers: {},
    }),
    /key id is not trusted/i,
  );
  assert.throws(
    () => verifyAuthorizationReceipt(signedReceipt(), {
      ...options,
      trustedIssuers: { [keyId]: otherPublicKey },
    }),
    /fingerprint is not trusted/i,
  );

  const tampered = signedReceipt();
  tampered.authorization.parameters.maxDepth = 7;
  assert.throws(() => verifyAuthorizationReceipt(tampered, options), /signature is invalid/i);

  for (const signature of ['abc', 'a='.repeat(32), '*'.repeat(86)]) {
    const malformed = signedReceipt();
    malformed.signature = signature;
    assert.throws(() => verifyAuthorizationReceipt(malformed, options), /canonical base64url/i);
  }
});

test('rejects duplicate authorization ids without mutating the registry', () => {
  const receipt = signedReceipt();
  const registry = [receipt];
  assert.throws(
    () => importAuthorizationReceipt(registry, signedReceipt(), options),
    /already present/i,
  );
  assert.deepEqual(registry, [receipt]);
});
