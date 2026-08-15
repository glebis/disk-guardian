import { createHash, createPublicKey, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, rename, unlink } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { CAPABILITY_PROFILES, CLEANUP_TRASH_ADAPTER_ID } from './capability-profiles.js';

export const PROFILE_LIFECYCLE_PROTOCOL = 'disk-guardian.profile-lifecycle.v1';
export const PROFILE_LIFECYCLE_GENESIS_DIGEST = `sha256:${'0'.repeat(64)}`;
const SHA256 = /^sha256:[0-9a-f]{64}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const MAX_HISTORY = 256;

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort()
    .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  if (typeof value === 'number' && !Number.isSafeInteger(value)) throw new TypeError('Lifecycle numbers must be safe integers');
  return JSON.stringify(value);
}

function body(manifest) {
  return {
    schemaVersion: manifest.schemaVersion,
    protocol: manifest.protocol,
    generation: manifest.generation,
    previousDigest: manifest.previousDigest,
    issuedAt: manifest.issuedAt,
    profiles: manifest.profiles,
  };
}

export function digestProfileLifecycle(manifest) {
  return `sha256:${createHash('sha256').update(canonical(body(manifest))).digest('hex')}`;
}

function exact(value, fields, label) {
  if (!value || Array.isArray(value) || typeof value !== 'object'
    || Object.keys(value).sort().join(',') !== [...fields].sort().join(',')) {
    throw new TypeError(`${label} has missing or unknown fields`);
  }
}

// A cleanup profile with no adapter behind it is retired at genesis, and the
// only state transitions this replica ever accepts are one active-to-retired
// retirement or the introduction of exactly one compiled profile carrying this
// exact bootstrap entry. guardian.cleanup.trash is the one cleanup profile
// with a real adapter; it is not gated here but by the two independent
// conditions of destructive-readiness spec §5.5 — the explicit enablement
// setting and a loaded Trash addon — plus a signed Personal Contracts
// authorization.
function safeBootstrapProfiles() {
  return CAPABILITY_PROFILES.map(({ id, version, digest, operation, adapterId }) => (
    operation === 'cleanup' && adapterId !== CLEANUP_TRASH_ADAPTER_ID
      ? { id, version, digest, state: 'retired',
        reason: 'Cleanup execution adapter is not available in this MVP.',
        retiredBy: 'system:migration', retiredAt: '1970-01-01T00:00:00.000Z' }
      : { id, version, digest, state: 'active' }));
}

function validateManifest(manifest, authority) {
  exact(manifest, ['schemaVersion', 'protocol', 'issuer', 'generation', 'previousDigest', 'issuedAt', 'profiles', 'signature'], 'profile lifecycle manifest');
  if (manifest.schemaVersion !== 1 || manifest.protocol !== PROFILE_LIFECYCLE_PROTOCOL
    || !Number.isSafeInteger(manifest.generation) || manifest.generation < 1
    || !SHA256.test(manifest.previousDigest ?? '')
    || !ISO.test(manifest.issuedAt ?? '') || new Date(manifest.issuedAt).toISOString() !== manifest.issuedAt
    || !Array.isArray(manifest.profiles) || manifest.profiles.length < 1
    || manifest.profiles.length > CAPABILITY_PROFILES.length) {
    throw new TypeError('profile lifecycle manifest schema is invalid');
  }
  exact(manifest.issuer, ['keyId', 'publicKeyFingerprint'], 'profile lifecycle issuer');
  if (manifest.issuer.keyId !== authority.keyId
    || manifest.issuer.publicKeyFingerprint !== authority.publicKeyFingerprint) {
    throw new TypeError('profile lifecycle manifest is not signed by the current active authority');
  }
  // The compiled registry may grow after a lifecycle was initialized, so a
  // manifest may cover a prefix of the registry; profiles are only ever
  // appended in compiled order by the introduction transition.
  for (const [index, entry] of manifest.profiles.entries()) {
    const compiled = CAPABILITY_PROFILES[index];
    const expectedFields = entry?.state === 'retired'
      ? ['id', 'version', 'digest', 'state', 'reason', 'retiredBy', 'retiredAt']
      : ['id', 'version', 'digest', 'state'];
    exact(entry, expectedFields, `profile lifecycle entry ${index}`);
    if (entry.id !== compiled.id || entry.version !== compiled.version || entry.digest !== compiled.digest
      || !['active', 'retired'].includes(entry.state)) {
      throw new TypeError('profile lifecycle does not match the exact compiled registry');
    }
    if (entry.state === 'retired' && (typeof entry.reason !== 'string' || entry.reason.trim() !== entry.reason
      || entry.reason.length < 1 || entry.reason.length > 256
      || typeof entry.retiredBy !== 'string' || entry.retiredBy.length < 1 || entry.retiredBy.length > 320
      || !ISO.test(entry.retiredAt ?? '') || new Date(entry.retiredAt).toISOString() !== entry.retiredAt)) {
      throw new TypeError('profile retirement metadata is invalid');
    }
  }
  const payload = { ...manifest };
  delete payload.signature;
  const signature = Buffer.from(manifest.signature ?? '', 'base64url');
  if (signature.length !== 64 || signature.toString('base64url') !== manifest.signature
    || !verify(null, Buffer.from(canonical(payload)),
      authority.publicKey?.type === 'public' ? authority.publicKey : createPublicKey(authority.publicKey), signature)) {
    throw new TypeError('profile lifecycle manifest signature is invalid');
  }
  return { manifest: structuredClone(manifest), digest: digestProfileLifecycle(manifest) };
}

async function ensureDir(path) {
  await mkdir(path, { recursive: true, mode: 0o700 });
  const metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink() || (metadata.mode & 0o777) !== 0o700
    || (typeof process.getuid === 'function' && metadata.uid !== process.getuid())) {
    throw new Error('profile lifecycle directory must be owner-only mode 0700');
  }
}

async function atomicWrite(path, value) {
  const temporary = join(dirname(path), `.${basename(path)}.${crypto.randomUUID()}.tmp`);
  let handle;
  try {
    handle = await open(temporary, 'wx', 0o600);
    await handle.writeFile(`${JSON.stringify(value)}\n`, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(temporary, path);
    const directory = await open(dirname(path), constants.O_RDONLY);
    try { await directory.sync(); } finally { await directory.close(); }
  } catch (error) {
    await handle?.close().catch(() => {});
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

function authorityRecord(authority) {
  const publicKey = authority.publicKey?.type === 'public'
    ? authority.publicKey : createPublicKey(authority.publicKey);
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const fingerprint = `sha256:${createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex')}`;
  const keyId = `pc-ed25519-${fingerprint.slice(7, 39)}`;
  if (keyId !== authority.keyId || fingerprint !== authority.publicKeyFingerprint) {
    throw new TypeError('profile lifecycle authority identity is invalid');
  }
  return { keyId, publicKeyFingerprint: fingerprint, publicKeyPem };
}

function validateReplica(value, trustedIssuers) {
  exact(value, ['schemaVersion', 'history'], 'profile lifecycle replica');
  if (value.schemaVersion !== 1 || !Array.isArray(value.history)
    || value.history.length < 1 || value.history.length > MAX_HISTORY) {
    throw new TypeError('profile lifecycle replica history is invalid');
  }
  let prior = null;
  for (const [index, entry] of value.history.entries()) {
    exact(entry, ['manifest', 'digest', 'authority'], `profile lifecycle history ${index}`);
    exact(entry.authority, ['keyId', 'publicKeyFingerprint', 'publicKeyPem'], `profile lifecycle authority ${index}`);
    const publicKey = createPublicKey(entry.authority.publicKeyPem);
    const authority = { ...entry.authority, publicKey };
    const normalizedAuthority = authorityRecord(authority);
    if (canonical(normalizedAuthority) !== canonical(entry.authority)) {
      throw new TypeError('profile lifecycle stored authority is noncanonical');
    }
    const trust = trustedIssuers?.[entry.authority.keyId]
      ?? (trustedIssuers instanceof Map ? trustedIssuers.get(entry.authority.keyId) : undefined);
    if (!trust) throw new TypeError('profile lifecycle signer is absent from authority trust history');
    const trusted = authorityRecord({
      keyId: entry.authority.keyId,
      publicKeyFingerprint: entry.authority.publicKeyFingerprint,
      publicKey: trust.publicKey ?? trust,
    });
    if (trusted.publicKeyPem !== entry.authority.publicKeyPem) {
      throw new TypeError('profile lifecycle signer does not match authority trust history');
    }
    const verified = validateManifest(entry.manifest, authority);
    if (verified.digest !== entry.digest || !SHA256.test(entry.digest)) {
      throw new TypeError('profile lifecycle stored digest is invalid');
    }
    if (index === 0) {
      if (entry.manifest.generation !== 1 || entry.manifest.previousDigest !== PROFILE_LIFECYCLE_GENESIS_DIGEST) {
        throw new TypeError('profile lifecycle history does not start at genesis');
      }
      // Genesis may predate registry growth: it must match the safe compiled
      // bootstrap prefix for the profiles it covers.
      const expected = safeBootstrapProfiles().slice(0, entry.manifest.profiles.length);
      if (entry.manifest.issuedAt !== '1970-01-01T00:00:00.000Z'
        || canonical(entry.manifest.profiles) !== canonical(expected)) {
        throw new TypeError('profile lifecycle genesis does not match the safe compiled bootstrap');
      }
    } else if (entry.manifest.generation !== prior.manifest.generation + 1
      || entry.manifest.previousDigest !== prior.digest) {
      throw new TypeError('profile lifecycle stored history is not contiguous');
    } else if (entry.manifest.profiles.length === prior.manifest.profiles.length + 1) {
      // Introduction: exactly one compiled profile appears, in registry order,
      // carrying its exact bootstrap state; every earlier entry is untouched.
      const before = prior.manifest.profiles;
      const after = entry.manifest.profiles;
      const prefixUnchanged = before.every((profile, profileIndex) => (
        canonical(profile) === canonical(after[profileIndex])));
      if (!prefixUnchanged || canonical(after[after.length - 1])
        !== canonical(safeBootstrapProfiles()[after.length - 1])) {
        throw new TypeError('profile lifecycle update is not one exact compiled-profile introduction');
      }
    } else {
      const changes = entry.manifest.profiles.map((profile, profileIndex) => ({
        before: prior.manifest.profiles[profileIndex], after: profile,
      })).filter(({ before, after }) => canonical(before) !== canonical(after));
      if (changes.length !== 1 || changes[0].before.state !== 'active'
        || changes[0].after.state !== 'retired'
        || changes[0].after.retiredAt !== entry.manifest.issuedAt) {
        throw new TypeError('profile lifecycle update is not one immutable active-to-retired transition');
      }
    }
    prior = entry;
  }
  return structuredClone(value);
}

export class ProfileLifecycleReplica {
  constructor(path) { this.path = resolve(path); }

  async withGate(operation) {
    await ensureDir(dirname(this.path));
    const lockPath = `${this.path}.lock`;
    let lock;
    for (let attempt = 0; attempt < 200; attempt += 1) {
      try {
        lock = await open(lockPath, 'wx', 0o600);
        break;
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        await delay(10);
      }
    }
    if (!lock) throw new Error('profile lifecycle gate is already held');
    try {
      return await operation();
    } finally {
      await lock.close();
      await unlink(lockPath).catch(() => {});
    }
  }

  async read(trustedIssuers) {
    let handle;
    try { handle = await open(this.path, constants.O_RDONLY | constants.O_NOFOLLOW); }
    catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
    try {
      const metadata = await handle.stat();
      if (!metadata.isFile() || (metadata.mode & 0o777) !== 0o600
        || (typeof process.getuid === 'function' && metadata.uid !== process.getuid())) {
        throw new Error('profile lifecycle replica must be an owner-only regular 0600 file');
      }
      const raw = await handle.readFile('utf8');
      if (!raw.endsWith('\n')) throw new Error('profile lifecycle replica is truncated');
      return validateReplica(JSON.parse(raw), trustedIssuers);
    } finally { await handle.close(); }
  }

  async import(manifest, authority, trustedIssuers) {
    const verified = { ...validateManifest(manifest, authority), authority: authorityRecord(authority) };
    return this.withGate(async () => {
      const replica = await this.read(trustedIssuers);
      if (!replica) {
        if (manifest.generation !== 1 || manifest.previousDigest !== PROFILE_LIFECYCLE_GENESIS_DIGEST) {
          throw new Error('profile lifecycle must initialize at generation 1 and the genesis digest');
        }
        const created = validateReplica({ schemaVersion: 1, history: [verified] }, trustedIssuers);
        await atomicWrite(this.path, created);
        return verified;
      }
      const head = replica.history.at(-1);
      const existing = replica.history.find((entry) => entry.manifest.generation === manifest.generation);
      if (existing) {
        if (verified.digest === existing.digest) return verified;
        throw new Error('profile lifecycle rollback or fork rejected');
      }
      if (manifest.generation <= head.manifest.generation) throw new Error('profile lifecycle rollback or fork rejected');
      if (manifest.generation !== head.manifest.generation + 1 || manifest.previousDigest !== head.digest) {
        throw new Error('profile lifecycle update is not contiguous');
      }
      if (replica.history.length >= MAX_HISTORY) throw new Error('profile lifecycle history limit reached');
      replica.history.push(verified);
      await atomicWrite(this.path, validateReplica(replica, trustedIssuers));
      return verified;
    });
  }

  async executionState(generation, digest, profile, trustedIssuers) {
    const replica = await this.read(trustedIssuers);
    if (!replica) throw new Error('profile lifecycle is not initialized');
    const known = replica.history.find((entry) => entry.manifest.generation === generation && entry.digest === digest);
    if (!known) throw new Error('receipt profile lifecycle point is not in accepted history');
    const head = replica.history.at(-1);
    const current = head.manifest.profiles.find((entry) => entry.id === profile.id
      && entry.version === profile.version && entry.digest === profile.digest);
    return {
      generation: head.manifest.generation,
      digest: head.digest,
      executableNow: current?.state === 'active',
      state: current?.state ?? 'unknown',
    };
  }
}
