import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
} from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdir, open, rename, unlink } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';

import { canonicalJson } from './run-event-chain.js';
import { advanceRunEventDigest } from './run-event-chain.js';

const FINGERPRINT = /^sha256:[0-9a-f]{64}$/;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const PAGE_FIELDS = [
  'schemaVersion', 'fromSequence', 'throughSequence', 'headSequence',
  'fromDigest', 'throughDigest', 'events', 'hasMore',
];

function exactObject(value, fields, label) {
  if (!value || Array.isArray(value) || typeof value !== 'object'
    || Object.getPrototypeOf(value) !== Object.prototype
    || Object.keys(value).length !== fields.length
    || fields.some((field) => !Object.hasOwn(value, field))
    || Object.keys(value).some((field) => !fields.includes(field))) {
    throw new TypeError(`${label} has missing or unknown fields`);
  }
}

function requireInstant(value, label) {
  if (typeof value !== 'string' || !ISO_INSTANT.test(value)
    || Number.isNaN(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(`${label} must be a canonical ISO instant`);
  }
}

function inspectKeyPair(publicKeyPem, privateKeyPem) {
  if (typeof publicKeyPem !== 'string' || typeof privateKeyPem !== 'string'
    || publicKeyPem.includes('PRIVATE KEY') || !privateKeyPem.includes('PRIVATE KEY')) {
    throw new TypeError('executor key material is invalid');
  }
  const publicKey = createPublicKey(publicKeyPem);
  const privateKey = createPrivateKey(privateKeyPem);
  if (publicKey.asymmetricKeyType !== 'ed25519' || privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Guardian executor keys must be Ed25519');
  }
  const canonicalPublic = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const canonicalPrivate = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  if (canonicalPublic !== publicKeyPem || canonicalPrivate !== privateKeyPem
    || !publicKey.equals(createPublicKey(privateKey))) {
    throw new Error('executor public and private keys do not match');
  }
  const digest = createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex');
  return {
    publicKey,
    privateKey,
    keyId: `guardian-ed25519-${digest.slice(0, 32)}`,
    publicKeyFingerprint: `sha256:${digest}`,
  };
}

export function inspectExecutorPublicKey(publicKeyPem) {
  if (typeof publicKeyPem !== 'string' || publicKeyPem.includes('PRIVATE KEY')) {
    throw new TypeError('executor public key PEM is invalid');
  }
  const publicKey = createPublicKey(publicKeyPem);
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Guardian executor public key must be Ed25519');
  }
  const canonical = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  if (canonical !== publicKeyPem) throw new TypeError('executor public key PEM must be canonical');
  const digest = createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex');
  return {
    publicKey,
    publicKeyPem: canonical,
    keyId: `guardian-ed25519-${digest.slice(0, 32)}`,
    publicKeyFingerprint: `sha256:${digest}`,
  };
}

function validateState(value) {
  exactObject(value, [
    'schemaVersion', 'generation', 'executorId', 'journalId',
    'activeKeyId', 'pendingKeyId', 'keys',
  ], 'executor identity state');
  if (value.schemaVersion !== 1 || !Number.isSafeInteger(value.generation) || value.generation < 1
    || !IDENTIFIER.test(value.executorId ?? '') || !IDENTIFIER.test(value.journalId ?? '')
    || !Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > 64
    || (value.activeKeyId !== null && !IDENTIFIER.test(value.activeKeyId ?? ''))
    || (value.pendingKeyId !== null && !IDENTIFIER.test(value.pendingKeyId ?? ''))) {
    throw new TypeError('executor identity state is malformed');
  }
  let active = 0;
  let pending = 0;
  const ids = new Set();
  const keys = value.keys.map((record, index) => {
    const optional = ['privateKeyPem', 'activatedAt', 'retiredAt', 'revokedAt'];
    const required = ['keyId', 'publicKeyFingerprint', 'publicKeyPem', 'state', 'createdAt'];
    if (!record || Array.isArray(record) || typeof record !== 'object'
      || required.some((field) => !Object.hasOwn(record, field))
      || Object.keys(record).some((field) => !required.includes(field) && !optional.includes(field))) {
      throw new TypeError(`executor identity key ${index} is malformed`);
    }
    requireInstant(record.createdAt, `executor identity key ${index}.createdAt`);
    const publicIdentity = inspectExecutorPublicKey(record.publicKeyPem);
    let privateKey;
    if (record.state === 'active' || record.state === 'pending') {
      if (typeof record.privateKeyPem !== 'string') throw new Error(`executor identity key ${index} private key is missing`);
      const identity = inspectKeyPair(record.publicKeyPem, record.privateKeyPem);
      privateKey = identity.privateKey;
    } else if (record.privateKeyPem !== undefined) {
      throw new Error(`executor identity key ${index} historical private key must not be retained`);
    }
    if (publicIdentity.keyId !== record.keyId
      || publicIdentity.publicKeyFingerprint !== record.publicKeyFingerprint
      || ids.has(record.keyId)
      || !['active', 'pending', 'retired', 'revoked'].includes(record.state)) {
      throw new Error(`executor identity key ${index} is inconsistent`);
    }
    ids.add(record.keyId);
    if (record.state === 'active') {
      active += 1; requireInstant(record.activatedAt, `executor identity key ${index}.activatedAt`);
      if (record.retiredAt || record.revokedAt) throw new Error('active executor key timestamps are invalid');
    } else if (record.state === 'pending') {
      pending += 1;
      if (record.activatedAt || record.retiredAt || record.revokedAt) throw new Error('pending executor key timestamps are invalid');
    } else if (record.state === 'retired') {
      requireInstant(record.activatedAt, `executor identity key ${index}.activatedAt`);
      requireInstant(record.retiredAt, `executor identity key ${index}.retiredAt`);
      if (record.revokedAt) throw new Error('retired executor key timestamps are invalid');
    } else {
      requireInstant(record.revokedAt, `executor identity key ${index}.revokedAt`);
      if (record.retiredAt) throw new Error('revoked executor key timestamps are invalid');
    }
    return { ...record, ...publicIdentity, ...(privateKey ? { privateKey } : {}) };
  });
  if (active !== (value.activeKeyId === null ? 0 : 1)
    || pending !== (value.pendingKeyId === null ? 0 : 1)
    || (value.activeKeyId !== null && !keys.some((key) => key.keyId === value.activeKeyId && key.state === 'active'))
    || (value.pendingKeyId !== null && !keys.some((key) => key.keyId === value.pendingKeyId && key.state === 'pending'))) {
    throw new Error('executor identity active or pending pointer is inconsistent');
  }
  return { state: structuredClone(value), keys };
}

async function secureDirectory(path, create = false) {
  if (create) await mkdir(path, { recursive: true, mode: 0o700 });
  const metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink() || (metadata.mode & 0o777) !== 0o700
    || (typeof process.getuid === 'function' && metadata.uid !== process.getuid())) {
    throw new Error('executor identity directory must be an owner-only real 0700 directory');
  }
}

async function readState(path, missing = false) {
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if (missing && error?.code === 'ENOENT') return null;
    throw error;
  }
  try {
    const metadata = await handle.stat();
    if (!metadata.isFile() || (metadata.mode & 0o777) !== 0o600
      || (typeof process.getuid === 'function' && metadata.uid !== process.getuid())) {
      throw new Error('executor identity must be an owner-only regular 0600 file');
    }
    const raw = await handle.readFile('utf8');
    if (!raw.endsWith('\n')) throw new Error('executor identity is truncated');
    return validateState(JSON.parse(raw));
  } finally {
    await handle.close();
  }
}

async function atomicWrite(path, state, exclusive = false) {
  await secureDirectory(dirname(path), true);
  const temporary = join(dirname(path), `.${basename(path)}.${crypto.randomUUID()}.tmp`);
  let handle;
  try {
    handle = await open(temporary, 'wx', 0o600);
    await handle.writeFile(`${JSON.stringify(state)}\n`);
    await handle.sync();
    await handle.close(); handle = null;
    if (exclusive) {
      await link(temporary, path);
      await unlink(temporary);
    } else await rename(temporary, path);
    const directory = await open(dirname(path), constants.O_RDONLY);
    try { await directory.sync(); } finally { await directory.close(); }
  } catch (error) {
    await handle?.close().catch(() => {});
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

async function withLock(path, operation) {
  await secureDirectory(dirname(path), true);
  const lockPath = `${path}.lock`;
  const lock = await open(lockPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
    .catch((error) => { if (error?.code === 'EEXIST') throw new Error('executor identity transition is already in progress'); throw error; });
  try { return await operation(); } finally { await lock.close(); await unlink(lockPath).catch(() => {}); }
}

function generateRecord(now, state = 'active') {
  const pair = generateKeyPairSync('ed25519');
  const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const identity = inspectKeyPair(publicKeyPem, privateKeyPem);
  return {
    keyId: identity.keyId,
    publicKeyFingerprint: identity.publicKeyFingerprint,
    publicKeyPem,
    privateKeyPem,
    state,
    createdAt: now,
    ...(state === 'active' ? { activatedAt: now } : {}),
  };
}

export async function initializeExecutorIdentity({
  identityPath, executorId = 'guardian.local', now = new Date().toISOString(), journalId,
}) {
  requireInstant(now, 'executor identity clock');
  if (!IDENTIFIER.test(executorId) || (journalId !== undefined && !IDENTIFIER.test(journalId))) {
    throw new TypeError('executorId or journalId is invalid');
  }
  const path = resolve(identityPath);
  return withLock(path, async () => {
    if (await readState(path, true)) throw new Error('executor identity is already initialized');
    const active = generateRecord(now);
    const state = {
      schemaVersion: 1,
      generation: 1,
      executorId,
      journalId: journalId ?? `guardian-journal-${crypto.randomUUID()}`,
      activeKeyId: active.keyId,
      pendingKeyId: null,
      keys: [active],
    };
    await atomicWrite(path, state, true);
    return publicStatus(validateState(state));
  });
}

export async function ensureExecutorIdentity(options) {
  const path = resolve(options.identityPath);
  const existing = await readState(path, true);
  if (existing) {
    if (options.executorId !== undefined && existing.state.executorId !== options.executorId) {
      throw new Error('executor identity does not match the requested executorId');
    }
    if (options.journalId !== undefined && existing.state.journalId !== options.journalId) {
      throw new Error('executor identity does not match the requested journalId');
    }
    return publicStatus(existing);
  }
  try { return await initializeExecutorIdentity(options); } catch (error) {
    if (!/already initialized/.test(error?.message ?? '')) throw error;
    return publicStatus(await readState(path));
  }
}

function publicStatus(validated) {
  const active = validated.keys.find((key) => key.keyId === validated.state.activeKeyId);
  const pending = validated.keys.find((key) => key.keyId === validated.state.pendingKeyId);
  const expose = (key) => key && ({
    keyId: key.keyId,
    publicKeyFingerprint: key.publicKeyFingerprint,
    publicKeyPem: key.publicKeyPem,
    state: key.state,
  });
  return {
    schemaVersion: 1,
    generation: validated.state.generation,
    executorId: validated.state.executorId,
    journalId: validated.state.journalId,
    active: expose(active) ?? null,
    pending: expose(pending) ?? null,
  };
}

export async function getExecutorIdentityStatus({ identityPath }) {
  const state = await readState(resolve(identityPath), true);
  return state ? publicStatus(state) : null;
}

export async function stageExecutorIdentityRotation({ identityPath, expectedGeneration, expectedOldFingerprint, now }) {
  requireInstant(now, 'executor rotation clock');
  if (!Number.isSafeInteger(expectedGeneration) || expectedGeneration < 1 || !FINGERPRINT.test(expectedOldFingerprint ?? '')) {
    throw new TypeError('executor rotation expectation is invalid');
  }
  const path = resolve(identityPath);
  return withLock(path, async () => {
    const validated = await readState(path);
    const active = validated.keys.find((key) => key.keyId === validated.state.activeKeyId);
    if (validated.state.generation !== expectedGeneration || !active
      || active.publicKeyFingerprint !== expectedOldFingerprint || validated.state.pendingKeyId !== null) {
      throw new Error('executor rotation expectation does not match current identity');
    }
    const pending = generateRecord(now, 'pending');
    const state = { ...validated.state, generation: expectedGeneration + 1, pendingKeyId: pending.keyId, keys: [...validated.state.keys, pending] };
    await atomicWrite(path, state);
    return publicStatus(validateState(state));
  });
}

export async function commitExecutorIdentityRotation({ identityPath, expectedGeneration, expectedOldFingerprint, expectedNewFingerprint, now }) {
  requireInstant(now, 'executor rotation clock');
  const path = resolve(identityPath);
  return withLock(path, async () => {
    const validated = await readState(path);
    const active = validated.keys.find((key) => key.keyId === validated.state.activeKeyId);
    const pending = validated.keys.find((key) => key.keyId === validated.state.pendingKeyId);
    if (validated.state.generation !== expectedGeneration || !active || !pending
      || active.publicKeyFingerprint !== expectedOldFingerprint
      || pending.publicKeyFingerprint !== expectedNewFingerprint) {
      throw new Error('executor rotation expectation does not match pending identity');
    }
    const keys = validated.state.keys.map((key) => key.keyId === active.keyId
      ? (() => { const { privateKeyPem: _discarded, ...historical } = key; return { ...historical, state: 'retired', retiredAt: now }; })()
      : key.keyId === pending.keyId ? { ...key, state: 'active', activatedAt: now } : key);
    const state = { ...validated.state, generation: expectedGeneration + 1, activeKeyId: pending.keyId, pendingKeyId: null, keys };
    await atomicWrite(path, state);
    return publicStatus(validateState(state));
  });
}

export async function revokeExecutorIdentity({ identityPath, expectedGeneration, expectedFingerprint, now }) {
  requireInstant(now, 'executor revocation clock');
  const path = resolve(identityPath);
  return withLock(path, async () => {
    const validated = await readState(path);
    const active = validated.keys.find((key) => key.keyId === validated.state.activeKeyId);
    if (validated.state.generation !== expectedGeneration || !active
      || active.publicKeyFingerprint !== expectedFingerprint || validated.state.pendingKeyId !== null) {
      throw new Error('executor revocation expectation does not match current identity');
    }
    const keys = validated.state.keys.map((key) => key.keyId === active.keyId
      ? (() => { const { privateKeyPem: _discarded, ...historical } = key; return { ...historical, state: 'revoked', revokedAt: now }; })() : key);
    const state = { ...validated.state, generation: expectedGeneration + 1, activeKeyId: null, keys };
    await atomicWrite(path, state);
    return publicStatus(validateState(state));
  });
}

function validatePage(page) {
  exactObject(page, PAGE_FIELDS, 'run event page');
  if (page.schemaVersion !== 1 || !Array.isArray(page.events) || typeof page.hasMore !== 'boolean') {
    throw new TypeError('run event page shape is invalid');
  }
  if (![page.fromSequence, page.throughSequence, page.headSequence]
    .every((value) => Number.isSafeInteger(value) && value >= 0)
    || page.fromSequence !== page.throughSequence - page.events.length + 1
    || page.headSequence < page.throughSequence
    || page.events.length > 100
    || !/^sha256:[0-9a-f]{64}$/.test(page.fromDigest ?? '')
    || !/^sha256:[0-9a-f]{64}$/.test(page.throughDigest ?? '')
    || page.hasMore !== (page.throughSequence < page.headSequence)) {
    throw new TypeError('run event page bounds or digests are invalid');
  }
  let digest = page.fromDigest;
  for (const event of page.events) digest = advanceRunEventDigest(digest, event);
  if (digest !== page.throughDigest) throw new Error('run event page digest does not match its events');
}

export async function attestRunEventPage({ identityPath, page, challenge }) {
  validatePage(page);
  if (!/^[0-9a-f]{64}$/.test(challenge ?? '')) {
    throw new TypeError('run event page challenge must be 32 lowercase hexadecimal bytes');
  }
  const validated = await readState(resolve(identityPath));
  if (validated.state.pendingKeyId !== null || validated.state.activeKeyId === null) {
    throw new Error('executor identity is not active');
  }
  const active = validated.keys.find((key) => key.keyId === validated.state.activeKeyId);
  const payload = {
    schemaVersion: 2,
    protocol: 'disk-guardian.run-event-page.v2',
    challenge,
    executor: {
      executorId: validated.state.executorId,
      journalId: validated.state.journalId,
      identityGeneration: validated.state.generation,
      keyId: active.keyId,
      publicKeyFingerprint: active.publicKeyFingerprint,
    },
    page: structuredClone(page),
  };
  return {
    ...payload,
    signature: {
      algorithm: 'Ed25519',
      value: sign(null, Buffer.from(canonicalJson(payload)), active.privateKey).toString('base64'),
    },
  };
}
