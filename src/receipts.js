import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { getCapabilityProfile, validateCapabilityParameters } from './capability-profiles.js';

const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const DECIMAL_BYTES = /^(0|[1-9]\d*)$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const DIGEST_PREFIX = 'sha256:';
const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;

function requirePlainObject(value, field) {
  if (!value || Array.isArray(value) || typeof value !== 'object'
    || Object.getPrototypeOf(value) !== Object.prototype) {
    throw new TypeError(`${field} must be a plain object`);
  }
}

function requireExactFields(value, required, optional, field) {
  requirePlainObject(value, field);
  const keys = Object.keys(value);
  const allowed = new Set([...required, ...optional]);
  const missing = required.filter((key) => !Object.hasOwn(value, key));
  const unknown = keys.filter((key) => !allowed.has(key));
  if (missing.length || unknown.length) {
    throw new TypeError(`${field} has missing or unknown fields`);
  }
}

function requireIdentifier(value, field) {
  if (typeof value !== 'string' || !IDENTIFIER.test(value)) {
    throw new TypeError(`${field} must be a valid identifier`);
  }
}

function requireInstant(value, field) {
  if (typeof value !== 'string' || !ISO_INSTANT.test(value)
    || Number.isNaN(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(`${field} must be a canonical ISO instant`);
  }
}

function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonical JSON numbers must be finite');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  requirePlainObject(value, 'canonical JSON value');
  return `{${Object.keys(value).sort().map((key) => (
    `${JSON.stringify(key)}:${canonicalJson(value[key])}`
  )).join(',')}}`;
}

function encodeDigest(bytes) {
  return `${DIGEST_PREFIX}${Buffer.from(bytes).toString('hex')}`;
}

function decodeCanonicalBase64Url(value, field, expectedBytes) {
  if (typeof value !== 'string' || !BASE64URL.test(value) || value.includes('=')) {
    throw new TypeError(`${field} must use canonical base64url encoding`);
  }
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.length !== expectedBytes || decoded.toString('base64url') !== value) {
    throw new TypeError(`${field} must use canonical base64url encoding`);
  }
  return decoded;
}

function requireDigest(value, field) {
  if (typeof value !== 'string' || !SHA256_DIGEST.test(value)) {
    throw new TypeError(`${field} must be a canonical lowercase sha256 digest`);
  }
}

function receiptPayload(receipt) {
  const { signature: ignored, ...payload } = receipt;
  return payload;
}

function asPublicKey(publicKey) {
  return publicKey?.type === 'public' ? publicKey : createPublicKey(publicKey);
}

function trustedIssuer(trustedIssuers, keyId) {
  if (trustedIssuers instanceof Map) return trustedIssuers.get(keyId);
  if (trustedIssuers && !Array.isArray(trustedIssuers) && typeof trustedIssuers === 'object') {
    return Object.hasOwn(trustedIssuers, keyId) ? trustedIssuers[keyId] : undefined;
  }
  throw new TypeError('trustedIssuers must be a Map or object keyed by key id');
}

function validateReceiptShape(receipt) {
  requireExactFields(receipt, ['schemaVersion', 'issuer', 'authorization', 'signature'], [], 'receipt');
  if (receipt.schemaVersion !== 1) throw new TypeError('unsupported receipt schema version');
  requireExactFields(receipt.issuer, ['keyId', 'publicKeyFingerprint'], [], 'receipt.issuer');
  requireIdentifier(receipt.issuer.keyId, 'receipt.issuer.keyId');
  requireDigest(receipt.issuer.publicKeyFingerprint, 'receipt.issuer.publicKeyFingerprint');

  const required = [
    'id', 'contractId', 'profile', 'parameters', 'executorId', 'expiresAt', 'issuedBy', 'issuedAt',
    'profileLifecycleGeneration', 'profileLifecycleDigest',
  ];
  const optional = ['previewRef', 'previewDigest', 'estimatedBytes'];
  requireExactFields(receipt.authorization, required, optional, 'receipt.authorization');
  const authorization = receipt.authorization;
  for (const field of ['id', 'contractId', 'executorId']) {
    requireIdentifier(authorization[field], `receipt.authorization.${field}`);
  }
  if (typeof authorization.issuedBy !== 'string'
    || authorization.issuedBy.length === 0 || authorization.issuedBy.length > 320) {
    throw new TypeError('receipt.authorization.issuedBy must be a non-empty identity up to 320 characters');
  }
  requireInstant(authorization.expiresAt, 'receipt.authorization.expiresAt');
  requireInstant(authorization.issuedAt, 'receipt.authorization.issuedAt');
  if (!Number.isSafeInteger(authorization.profileLifecycleGeneration)
    || authorization.profileLifecycleGeneration < 1) {
    throw new TypeError('receipt.authorization.profileLifecycleGeneration must be a positive safe integer');
  }
  requireDigest(authorization.profileLifecycleDigest, 'receipt.authorization.profileLifecycleDigest');
  requireExactFields(authorization.profile, ['id', 'version', 'digest'], [], 'receipt.authorization.profile');
  requireIdentifier(authorization.profile.id, 'receipt.authorization.profile.id');
  if (!Number.isSafeInteger(authorization.profile.version) || authorization.profile.version < 1) {
    throw new TypeError('receipt.authorization.profile.version must be a positive safe integer');
  }
  if (typeof authorization.profile.digest !== 'string'
    || !SHA256_DIGEST.test(authorization.profile.digest)) {
    throw new TypeError('receipt.authorization.profile.digest must be a canonical sha256 digest');
  }
  decodeCanonicalBase64Url(receipt.signature, 'receipt.signature', 64);
}

export function fingerprintPublicKey(publicKey) {
  const key = asPublicKey(publicKey);
  if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('receipt public key must be Ed25519');
  const der = key.export({ type: 'spki', format: 'der' });
  return encodeDigest(createHash('sha256').update(der).digest());
}

export function canonicalReceiptPayload(receipt) {
  requirePlainObject(receipt, 'receipt');
  return canonicalJson(receiptPayload(receipt));
}

export function verifyAuthorizationReceipt(receipt, {
  now,
  executorId,
  trustedIssuers,
  allowExpired = false,
}) {
  validateReceiptShape(receipt);
  requireInstant(now, 'now');
  requireIdentifier(executorId, 'executorId');

  const trust = trustedIssuer(trustedIssuers, receipt.issuer.keyId);
  if (!trust) throw new TypeError('receipt issuer key id is not trusted');
  const publicKey = trust.publicKey ?? trust;
  const fingerprint = fingerprintPublicKey(publicKey);
  if (trust.publicKeyFingerprint !== undefined && trust.publicKeyFingerprint !== fingerprint) {
    throw new TypeError('trusted issuer fingerprint does not match its public key');
  }
  if (receipt.issuer.publicKeyFingerprint !== fingerprint) {
    throw new TypeError('receipt issuer fingerprint is not trusted');
  }

  const authorization = receipt.authorization;
  if (authorization.executorId !== executorId) throw new TypeError('receipt belongs to a different executor');
  if (!allowExpired && now >= authorization.expiresAt) throw new TypeError('receipt authorization has expired');
  if (authorization.issuedAt > now || authorization.issuedAt >= authorization.expiresAt) {
    throw new TypeError('receipt authorization has an invalid issuance interval');
  }

  const profile = getCapabilityProfile(authorization.profile.id, authorization.profile.version);
  if (!profile) throw new TypeError('receipt capability profile is not in the registry');
  if (authorization.profile.digest !== profile.digest) {
    throw new TypeError('receipt capability profile digest does not match the registry');
  }
  if (validateCapabilityParameters(profile, authorization.parameters)) {
    throw new TypeError('receipt parameters do not match the capability profile');
  }
  const lifetimeMs = Date.parse(authorization.expiresAt) - Date.parse(authorization.issuedAt);
  if (lifetimeMs > profile.maxAuthorizationLifetimeSeconds * 1000) {
    throw new TypeError('receipt authorization exceeds the capability lifetime');
  }

  const cleanupFields = ['previewRef', 'previewDigest', 'estimatedBytes'];
  if (profile.operation === 'cleanup') {
    if (cleanupFields.some((field) => !Object.hasOwn(authorization, field))) {
      throw new TypeError('cleanup receipt requires previewRef, previewDigest, and estimatedBytes');
    }
    requireIdentifier(authorization.previewRef, 'receipt.authorization.previewRef');
    requireDigest(authorization.previewDigest, 'receipt.authorization.previewDigest');
    if (typeof authorization.estimatedBytes !== 'string'
      || authorization.estimatedBytes.length > 40 || !DECIMAL_BYTES.test(authorization.estimatedBytes)) {
      throw new TypeError('receipt.authorization.estimatedBytes must be a canonical decimal byte string');
    }
    const maximum = profile.maxEstimatedBytes;
    if (typeof maximum !== 'string' || !DECIMAL_BYTES.test(maximum)
      || BigInt(authorization.estimatedBytes) > BigInt(maximum)) {
      throw new TypeError('cleanup receipt estimatedBytes exceeds the capability profile');
    }
  } else if (profile.operation === 'scan') {
    if (cleanupFields.some((field) => Object.hasOwn(authorization, field))) {
      throw new TypeError('scan receipt must not contain cleanup preview fields');
    }
  } else {
    throw new TypeError('receipt capability profile operation is unsupported');
  }

  const signature = decodeCanonicalBase64Url(receipt.signature, 'receipt.signature', 64);
  const valid = verifySignature(
    null,
    Buffer.from(canonicalJson(receiptPayload(receipt)), 'utf8'),
    asPublicKey(publicKey),
    signature,
  );
  if (!valid) throw new TypeError('receipt signature is invalid');
  return structuredClone(receipt);
}

export function importAuthorizationReceipt(registry, receipt, options) {
  if (!Array.isArray(registry)) throw new TypeError('receipt registry must be an array');
  if (registry.some((entry) => entry?.authorization?.id === receipt?.authorization?.id)) {
    throw new TypeError('authorization id is already present in the receipt registry');
  }
  const verified = verifyAuthorizationReceipt(receipt, options);
  return [...structuredClone(registry), verified];
}
