import {
  createHash,
  createPublicKey,
} from 'node:crypto';
import { constants } from 'node:fs';
import {
  lstat,
  link,
  mkdir,
  open,
  rename,
  unlink,
} from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';

const FINGERPRINT = /^sha256:[0-9a-f]{64}$/;
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const KEY_STATES = new Set(['active', 'pending', 'retired', 'revoked']);
const EVENT_TYPES = new Set([
  'trust_initialized',
  'legacy_migrated',
  'rotation_staged',
  'rotation_committed',
  'rotation_aborted',
  'active_revoked',
]);
const MAX_PUBLIC_KEY_BYTES = 16_384;
const MAX_REASON_LENGTH = 200;
const MAX_KEYS = 256;
const MAX_EVENTS = 1_024;

function exactObject(value, required, optional, field) {
  if (!value || Array.isArray(value) || typeof value !== 'object'
    || Object.getPrototypeOf(value) !== Object.prototype) {
    throw new TypeError(`${field} must be a plain object`);
  }
  const allowed = new Set([...required, ...optional]);
  if (required.some((key) => !Object.hasOwn(value, key))
    || Object.keys(value).some((key) => !allowed.has(key))) {
    throw new TypeError(`${field} has missing or unknown fields`);
  }
}

function requireInstant(value, field) {
  if (typeof value !== 'string' || !ISO_INSTANT.test(value)
    || Number.isNaN(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(`${field} must be a canonical ISO instant`);
  }
}

function requireFingerprint(value, field) {
  if (!FINGERPRINT.test(value ?? '')) {
    throw new TypeError(`${field} must be a lowercase sha256 fingerprint`);
  }
}

function requireGeneration(value, field = 'expectedGeneration') {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError(`${field} must be a positive safe integer`);
  }
}

function requireReason(value) {
  if (typeof value !== 'string' || value.trim() !== value || value.length < 1
    || value.length > MAX_REASON_LENGTH || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new TypeError(`reason must be 1-${MAX_REASON_LENGTH} printable characters`);
  }
}

function identityFromPublicKey(publicKey) {
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Personal Contracts authority key must be Ed25519');
  }
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const digest = createHash('sha256').update(spki).digest('hex');
  return {
    keyId: `pc-ed25519-${digest.slice(0, 32)}`,
    publicKeyFingerprint: `sha256:${digest}`,
  };
}

async function inspectOwnerDirectory(path, { create = false } = {}) {
  if (create) await mkdir(path, { recursive: true, mode: 0o700 });
  const metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()
    || (metadata.mode & 0o777) !== 0o700
    || (typeof process.getuid === 'function' && metadata.uid !== process.getuid())) {
    throw new Error('Guardian authority directory must be an owner-only real 0700 directory');
  }
}

async function readOwnerFile(path, { missing = false, label }) {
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
      throw new Error(`${label} must be an owner-only regular 0600 file`);
    }
    return await handle.readFile('utf8');
  } finally {
    await handle.close();
  }
}

async function atomicWrite(path, value, { exclusive = false } = {}) {
  await inspectOwnerDirectory(dirname(path), { create: true });
  const temporary = join(dirname(path), `.${basename(path)}.${crypto.randomUUID()}.tmp`);
  let handle;
  try {
    handle = await open(temporary, 'wx', 0o600);
    await handle.writeFile(`${JSON.stringify(value)}\n`, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;
    if (exclusive) {
      // link(2) publishes the already-complete inode and fails if the target
      // exists, avoiding both overwrite and a transient empty destination.
      await link(temporary, path);
      await unlink(temporary);
    } else {
      await rename(temporary, path);
    }
    const directory = await open(dirname(path), constants.O_RDONLY);
    try {
      await directory.sync();
    } finally {
      await directory.close();
    }
  } catch (error) {
    await handle?.close().catch(() => {});
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

async function withRegistryLock(path, operation) {
  await inspectOwnerDirectory(dirname(path), { create: true });
  const lockPath = `${path}.lock`;
  let lock;
  try {
    lock = await open(lockPath, 'wx', 0o600);
  } catch (error) {
    if (error?.code === 'EEXIST') throw new Error('authority trust registry update is already in progress');
    throw error;
  }
  try {
    return await operation();
  } finally {
    await lock.close();
    await unlink(lockPath).catch(() => {});
  }
}

export function inspectAuthorityPublicKey(publicKeyPem) {
  if (typeof publicKeyPem !== 'string'
    || Buffer.byteLength(publicKeyPem, 'utf8') > MAX_PUBLIC_KEY_BYTES
    || !publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----\n')
    || !publicKeyPem.endsWith('-----END PUBLIC KEY-----\n')
    || publicKeyPem.includes('PRIVATE KEY')) {
    throw new TypeError('authority public key PEM is invalid or too large');
  }
  const publicKey = createPublicKey(publicKeyPem);
  const canonicalPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  if (publicKeyPem !== canonicalPem) {
    throw new TypeError('authority public key PEM must be canonical SPKI PEM');
  }
  return {
    publicKey,
    publicKeyPem: canonicalPem,
    ...identityFromPublicKey(publicKey),
  };
}

function validateKeyRecord(record, index) {
  const field = `authority trust key ${index}`;
  exactObject(record,
    ['keyId', 'publicKeyFingerprint', 'publicKeyPem', 'state', 'addedAt'],
    ['activatedAt', 'retiredAt', 'revokedAt'], field);
  if (!KEY_STATES.has(record.state)) throw new TypeError(`${field} state is invalid`);
  requireInstant(record.addedAt, `${field}.addedAt`);
  const identity = inspectAuthorityPublicKey(record.publicKeyPem);
  if (identity.keyId !== record.keyId
    || identity.publicKeyFingerprint !== record.publicKeyFingerprint
    || identity.publicKeyPem !== record.publicKeyPem) {
    throw new Error(`${field} identity does not match its public key`);
  }
  if (record.state === 'active') {
    requireInstant(record.activatedAt, `${field}.activatedAt`);
    if (record.retiredAt || record.revokedAt) throw new TypeError(`${field} active timestamps are invalid`);
  } else if (record.state === 'pending') {
    if (record.activatedAt || record.retiredAt || record.revokedAt) {
      throw new TypeError(`${field} pending timestamps are invalid`);
    }
  } else if (record.state === 'retired') {
    requireInstant(record.activatedAt, `${field}.activatedAt`);
    requireInstant(record.retiredAt, `${field}.retiredAt`);
    if (record.revokedAt) throw new TypeError(`${field} retired timestamps are invalid`);
  } else {
    requireInstant(record.revokedAt, `${field}.revokedAt`);
    if (record.retiredAt) throw new TypeError(`${field} revoked timestamps are invalid`);
  }
  return identity;
}

function validateEvent(event, index, keyIds) {
  const field = `authority trust event ${index}`;
  exactObject(event, ['sequence', 'type', 'occurredAt', 'keyId'], ['previousKeyId', 'reason'], field);
  if (event.sequence !== index + 1 || !EVENT_TYPES.has(event.type)) {
    throw new TypeError(`${field} sequence or type is invalid`);
  }
  requireInstant(event.occurredAt, `${field}.occurredAt`);
  if (!keyIds.has(event.keyId) || (event.previousKeyId && !keyIds.has(event.previousKeyId))) {
    throw new TypeError(`${field} references an unknown key`);
  }
  if (event.reason !== undefined) requireReason(event.reason);
  const needsPrevious = event.type === 'rotation_staged'
    || event.type === 'rotation_committed'
    || event.type === 'rotation_aborted';
  if (needsPrevious !== Object.hasOwn(event, 'previousKeyId')) {
    throw new TypeError(`${field} previousKeyId is invalid for its type`);
  }
  const needsReason = event.type === 'rotation_aborted' || event.type === 'active_revoked';
  if (needsReason !== Object.hasOwn(event, 'reason')) {
    throw new TypeError(`${field} reason is invalid for its type`);
  }
}

function validateRegistryHistory(registry) {
  const records = new Map(registry.keys.map((record) => [record.keyId, record]));
  const first = registry.events[0];
  if (!['trust_initialized', 'legacy_migrated'].includes(first.type)) {
    throw new TypeError('authority trust history must begin with initialization or migration');
  }
  const firstRecord = records.get(first.keyId);
  if (firstRecord.addedAt !== first.occurredAt
    || firstRecord.activatedAt !== first.occurredAt) {
    throw new TypeError('authority trust initial key timestamps do not match history');
  }
  const logicalStates = new Map([[first.keyId, 'active']]);
  let activeKeyId = first.keyId;
  let pendingKeyId = null;
  let priorAt = first.occurredAt;
  for (const event of registry.events.slice(1)) {
    if (Date.parse(event.occurredAt) < Date.parse(priorAt)) {
      throw new TypeError('authority trust event timestamps regress');
    }
    priorAt = event.occurredAt;
    const record = records.get(event.keyId);
    if (event.type === 'rotation_staged') {
      if (activeKeyId === null || pendingKeyId !== null
        || event.previousKeyId !== activeKeyId || logicalStates.has(event.keyId)
        || record.addedAt !== event.occurredAt) {
        throw new TypeError('authority rotation staged history is inconsistent');
      }
      logicalStates.set(event.keyId, 'pending');
      pendingKeyId = event.keyId;
    } else if (event.type === 'rotation_committed') {
      if (pendingKeyId !== event.keyId || event.previousKeyId !== activeKeyId
        || record.activatedAt !== event.occurredAt
        || records.get(activeKeyId).retiredAt !== event.occurredAt) {
        throw new TypeError('authority rotation committed history is inconsistent');
      }
      logicalStates.set(activeKeyId, 'retired');
      logicalStates.set(pendingKeyId, 'active');
      activeKeyId = pendingKeyId;
      pendingKeyId = null;
    } else if (event.type === 'rotation_aborted') {
      if (pendingKeyId !== event.keyId || event.previousKeyId !== activeKeyId
        || record.revokedAt !== event.occurredAt) {
        throw new TypeError('authority rotation aborted history is inconsistent');
      }
      logicalStates.set(pendingKeyId, 'revoked');
      pendingKeyId = null;
    } else if (event.type === 'active_revoked') {
      if (pendingKeyId !== null || activeKeyId !== event.keyId
        || record.revokedAt !== event.occurredAt) {
        throw new TypeError('active authority revocation history is inconsistent');
      }
      logicalStates.set(activeKeyId, 'revoked');
      activeKeyId = null;
    } else {
      throw new TypeError('authority trust initialization may only occur once');
    }
  }
  if (logicalStates.size !== records.size
    || activeKeyId !== registry.activeKeyId
    || pendingKeyId !== registry.pendingKeyId
    || [...logicalStates].some(([keyId, state]) => records.get(keyId).state !== state)) {
    throw new TypeError('authority trust key states do not match history');
  }
}

export function validateAuthorityTrustRegistry(value) {
  exactObject(value,
    ['schemaVersion', 'generation', 'activeKeyId', 'pendingKeyId', 'keys', 'events'],
    [], 'authority trust registry');
  if (value.schemaVersion !== 1) throw new TypeError('unsupported authority trust registry schema');
  requireGeneration(value.generation, 'authority trust registry generation');
  if (!Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > MAX_KEYS
    || !Array.isArray(value.events) || value.events.length < 1 || value.events.length > MAX_EVENTS
    || value.events.length !== value.generation) {
    throw new TypeError('authority trust registry key or event history is invalid');
  }
  const keyIds = new Set();
  const fingerprints = new Set();
  const states = new Map();
  for (const [index, record] of value.keys.entries()) {
    validateKeyRecord(record, index);
    if (keyIds.has(record.keyId) || fingerprints.has(record.publicKeyFingerprint)) {
      throw new TypeError('authority trust registry contains duplicate keys');
    }
    keyIds.add(record.keyId);
    fingerprints.add(record.publicKeyFingerprint);
    states.set(record.keyId, record.state);
  }
  for (const [index, event] of value.events.entries()) validateEvent(event, index, keyIds);
  validateRegistryHistory(value);
  const active = value.keys.filter((record) => record.state === 'active');
  const pending = value.keys.filter((record) => record.state === 'pending');
  if (active.length > 1 || pending.length > 1
    || (value.activeKeyId === null) !== (active.length === 0)
    || (value.pendingKeyId === null) !== (pending.length === 0)
    || (active[0] && active[0].keyId !== value.activeKeyId)
    || (pending[0] && pending[0].keyId !== value.pendingKeyId)) {
    throw new TypeError('authority trust registry active or pending pointer is invalid');
  }
  if (active.length === 0) {
    const last = value.events.at(-1);
    if (pending.length !== 0 || last.type !== 'active_revoked'
      || states.get(last.keyId) !== 'revoked') {
      throw new TypeError('authority trust registry may lack an active key only after revocation');
    }
  }
  return structuredClone(value);
}

export async function loadAuthorityTrustRegistry({ trustPath }) {
  if (typeof trustPath !== 'string' || trustPath.length === 0) {
    throw new TypeError('authority trust registry path is required');
  }
  const path = resolve(trustPath);
  try {
    await inspectOwnerDirectory(dirname(path));
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  const raw = await readOwnerFile(path, {
    missing: true,
    label: 'authority trust registry',
  });
  if (raw === null) return null;
  if (!raw.endsWith('\n')) throw new Error('authority trust registry is truncated');
  return validateAuthorityTrustRegistry(JSON.parse(raw));
}

async function readAuthorityPublicKeyFile(path, label) {
  await inspectOwnerDirectory(dirname(resolve(path)));
  return readOwnerFile(path, { label });
}

function recordToAuthority(record) {
  const identity = inspectAuthorityPublicKey(record.publicKeyPem);
  return {
    publicKey: identity.publicKey,
    publicKeyPem: identity.publicKeyPem,
    keyId: identity.keyId,
    publicKeyFingerprint: identity.publicKeyFingerprint,
  };
}

export async function loadTrustedAuthority({ trustPath }) {
  const registry = await loadAuthorityTrustRegistry({ trustPath });
  if (!registry) return null;
  if (registry.pendingKeyId !== null) {
    throw new Error('authority rotation is pending; authorization import and execution are blocked');
  }
  if (registry.activeKeyId === null) throw new Error('Personal Contracts authority trust is revoked');
  return recordToAuthority(registry.keys.find(({ keyId }) => keyId === registry.activeKeyId));
}

export async function loadAuthorityAuditKeyring({ trustPath }) {
  const registry = await loadAuthorityTrustRegistry({ trustPath });
  if (!registry) return { generation: 0, trustedIssuers: {} };
  const trustedIssuers = Object.fromEntries(registry.keys.map((record) => {
    const authority = recordToAuthority(record);
    return [authority.keyId, {
      publicKey: authority.publicKey,
      publicKeyFingerprint: authority.publicKeyFingerprint,
    }];
  }));
  return { generation: registry.generation, trustedIssuers };
}

export async function getAuthorityTrustStatus({ trustPath }) {
  const registry = await loadAuthorityTrustRegistry({ trustPath });
  if (!registry) return { trusted: false, state: 'uninitialized', generation: 0 };
  const summarize = (keyId) => {
    if (keyId === null) return null;
    const record = registry.keys.find((candidate) => candidate.keyId === keyId);
    return {
      keyId: record.keyId,
      publicKeyFingerprint: record.publicKeyFingerprint,
      state: record.state,
    };
  };
  return {
    trusted: registry.activeKeyId !== null && registry.pendingKeyId === null,
    state: registry.pendingKeyId !== null
      ? 'pending_rotation'
      : registry.activeKeyId === null ? 'revoked' : 'active',
    generation: registry.generation,
    active: summarize(registry.activeKeyId),
    pending: summarize(registry.pendingKeyId),
    retiredKeyCount: registry.keys.filter(({ state }) => state === 'retired').length,
    revokedKeyCount: registry.keys.filter(({ state }) => state === 'revoked').length,
  };
}

function initialRegistry(candidate, now, eventType) {
  requireInstant(now, 'now');
  return {
    schemaVersion: 1,
    generation: 1,
    activeKeyId: candidate.keyId,
    pendingKeyId: null,
    keys: [{
      keyId: candidate.keyId,
      publicKeyFingerprint: candidate.publicKeyFingerprint,
      publicKeyPem: candidate.publicKeyPem,
      state: 'active',
      addedAt: now,
      activatedAt: now,
    }],
    events: [{ sequence: 1, type: eventType, occurredAt: now, keyId: candidate.keyId }],
  };
}

async function initializeFromFile({ trustPath, sourcePath, expectedFingerprint, now, eventType }) {
  requireFingerprint(expectedFingerprint, 'expectedFingerprint');
  const candidate = inspectAuthorityPublicKey(await readAuthorityPublicKeyFile(
    sourcePath,
    eventType === 'legacy_migrated'
      ? 'legacy Guardian authority public key'
      : 'Personal Contracts authority public pointer',
  ));
  if (candidate.publicKeyFingerprint !== expectedFingerprint) {
    throw new Error('authority public key does not match the confirmed fingerprint');
  }
  const path = resolve(trustPath);
  return withRegistryLock(path, async () => {
    if (await loadAuthorityTrustRegistry({ trustPath: path })) {
      throw new Error('authority trust registry is already initialized');
    }
    const registry = validateAuthorityTrustRegistry(initialRegistry(candidate, now, eventType));
    await atomicWrite(path, registry, { exclusive: true });
    return { registry, authority: recordToAuthority(registry.keys[0]) };
  });
}

export function initializeAuthorityTrust(options) {
  return initializeFromFile({
    trustPath: options.trustPath,
    sourcePath: options.activePublicKeyPath,
    expectedFingerprint: options.expectedFingerprint,
    now: options.now,
    eventType: 'trust_initialized',
  });
}

export function migrateLegacyAuthorityTrust(options) {
  return initializeFromFile({
    trustPath: options.trustPath,
    sourcePath: options.legacyPublicKeyPath,
    expectedFingerprint: options.expectedFingerprint,
    now: options.now,
    eventType: 'legacy_migrated',
  });
}

async function mutateRegistry({ trustPath, expectedGeneration }, mutation) {
  requireGeneration(expectedGeneration);
  const path = resolve(trustPath);
  return withRegistryLock(path, async () => {
    const registry = await loadAuthorityTrustRegistry({ trustPath: path });
    if (!registry) throw new Error('authority trust registry is not initialized');
    if (registry.generation !== expectedGeneration) {
      throw new Error(`authority trust generation conflict: expected ${expectedGeneration}, found ${registry.generation}`);
    }
    const updated = validateAuthorityTrustRegistry(mutation(structuredClone(registry)));
    if (updated.generation !== registry.generation + 1) {
      throw new Error('authority trust mutation did not advance exactly one generation');
    }
    await atomicWrite(path, updated);
    return updated;
  });
}

function expectFingerprints(registry, expectedOldFingerprint, expectedNewFingerprint) {
  requireFingerprint(expectedOldFingerprint, 'expectedOldFingerprint');
  requireFingerprint(expectedNewFingerprint, 'expectedNewFingerprint');
  const active = registry.keys.find(({ keyId }) => keyId === registry.activeKeyId);
  const pending = registry.keys.find(({ keyId }) => keyId === registry.pendingKeyId);
  if (!active || active.publicKeyFingerprint !== expectedOldFingerprint) {
    throw new Error('active authority does not match the confirmed old fingerprint');
  }
  if (!pending || pending.publicKeyFingerprint !== expectedNewFingerprint) {
    throw new Error('pending authority does not match the confirmed new fingerprint');
  }
  return { active, pending };
}

export async function stageAuthorityRotation({
  trustPath,
  publicKeyPem,
  expectedGeneration,
  expectedOldFingerprint,
  expectedNewFingerprint,
  now,
}) {
  requireInstant(now, 'now');
  requireFingerprint(expectedOldFingerprint, 'expectedOldFingerprint');
  requireFingerprint(expectedNewFingerprint, 'expectedNewFingerprint');
  const candidate = inspectAuthorityPublicKey(publicKeyPem);
  if (candidate.publicKeyFingerprint !== expectedNewFingerprint) {
    throw new Error('staged authority does not match the confirmed new fingerprint');
  }
  return mutateRegistry({ trustPath, expectedGeneration }, (registry) => {
    if (registry.activeKeyId === null) throw new Error('revoked authority trust cannot stage rotation');
    if (registry.pendingKeyId !== null) throw new Error('an authority rotation is already pending');
    const active = registry.keys.find(({ keyId }) => keyId === registry.activeKeyId);
    if (active.publicKeyFingerprint !== expectedOldFingerprint) {
      throw new Error('active authority does not match the confirmed old fingerprint');
    }
    if (registry.keys.some(({ keyId, publicKeyFingerprint }) => (
      keyId === candidate.keyId || publicKeyFingerprint === candidate.publicKeyFingerprint
    ))) throw new Error('staged authority key is already recorded');
    registry.generation += 1;
    registry.pendingKeyId = candidate.keyId;
    registry.keys.push({
      keyId: candidate.keyId,
      publicKeyFingerprint: candidate.publicKeyFingerprint,
      publicKeyPem: candidate.publicKeyPem,
      state: 'pending',
      addedAt: now,
    });
    registry.events.push({
      sequence: registry.generation,
      type: 'rotation_staged',
      occurredAt: now,
      keyId: candidate.keyId,
      previousKeyId: active.keyId,
    });
    return registry;
  });
}

export async function commitAuthorityRotation({
  trustPath,
  activePublicKeyPath,
  expectedGeneration,
  expectedOldFingerprint,
  expectedNewFingerprint,
  now,
}) {
  requireInstant(now, 'now');
  const pointer = inspectAuthorityPublicKey(await readAuthorityPublicKeyFile(
    activePublicKeyPath,
    'Personal Contracts authority public pointer',
  ));
  if (pointer.publicKeyFingerprint !== expectedNewFingerprint) {
    throw new Error('Personal Contracts active pointer does not match the staged new fingerprint');
  }
  return mutateRegistry({ trustPath, expectedGeneration }, (registry) => {
    const { active, pending } = expectFingerprints(
      registry, expectedOldFingerprint, expectedNewFingerprint,
    );
    if (pointer.keyId !== pending.keyId || pointer.publicKeyPem !== pending.publicKeyPem) {
      throw new Error('Personal Contracts active pointer key does not match the staged key');
    }
    active.state = 'retired';
    active.retiredAt = now;
    pending.state = 'active';
    pending.activatedAt = now;
    registry.generation += 1;
    registry.activeKeyId = pending.keyId;
    registry.pendingKeyId = null;
    registry.events.push({
      sequence: registry.generation,
      type: 'rotation_committed',
      occurredAt: now,
      keyId: pending.keyId,
      previousKeyId: active.keyId,
    });
    return registry;
  });
}

export async function abortAuthorityRotation({
  trustPath,
  expectedGeneration,
  expectedOldFingerprint,
  expectedNewFingerprint,
  reason,
  now,
}) {
  requireInstant(now, 'now');
  requireReason(reason);
  return mutateRegistry({ trustPath, expectedGeneration }, (registry) => {
    const { active, pending } = expectFingerprints(
      registry, expectedOldFingerprint, expectedNewFingerprint,
    );
    pending.state = 'revoked';
    pending.revokedAt = now;
    registry.generation += 1;
    registry.pendingKeyId = null;
    registry.events.push({
      sequence: registry.generation,
      type: 'rotation_aborted',
      occurredAt: now,
      keyId: pending.keyId,
      previousKeyId: active.keyId,
      reason,
    });
    return registry;
  });
}

export async function revokeActiveAuthority({
  trustPath,
  expectedGeneration,
  expectedFingerprint,
  reason,
  now,
}) {
  requireInstant(now, 'now');
  requireFingerprint(expectedFingerprint, 'expectedFingerprint');
  requireReason(reason);
  return mutateRegistry({ trustPath, expectedGeneration }, (registry) => {
    if (registry.pendingKeyId !== null) {
      throw new Error('abort the pending authority rotation before revoking the active key');
    }
    const active = registry.keys.find(({ keyId }) => keyId === registry.activeKeyId);
    if (!active || active.publicKeyFingerprint !== expectedFingerprint) {
      throw new Error('active authority does not match the confirmed fingerprint');
    }
    active.state = 'revoked';
    active.revokedAt = now;
    registry.generation += 1;
    registry.activeKeyId = null;
    registry.events.push({
      sequence: registry.generation,
      type: 'active_revoked',
      occurredAt: now,
      keyId: active.keyId,
      reason,
    });
    return registry;
  });
}
