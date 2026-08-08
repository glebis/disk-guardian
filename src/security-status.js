import {
  getAuthorityTrustStatus,
  loadAuthorityAuditKeyring,
} from './authority-trust.js';
import { getExecutorIdentityStatus } from './executor-identity.js';
import { ProfileLifecycleReplica } from './profile-lifecycle.js';

const FINGERPRINT = /^sha256:[0-9a-f]{64}$/;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function publicKey(key, label) {
  if (key === null) return null;
  if (!key || !IDENTIFIER.test(key.keyId ?? '')
    || !FINGERPRINT.test(key.publicKeyFingerprint ?? '')) {
    throw new TypeError(`${label} is malformed`);
  }
  return {
    keyId: key.keyId,
    publicKeyFingerprint: key.publicKeyFingerprint,
  };
}

function executionStatus(health) {
  if (health?.schemaVersion === 1 && health.status === 'available') {
    return { status: 'available' };
  }
  if (health?.schemaVersion === 1 && health.status === 'degraded'
    && health.reason?.code === 'execution_store_lock_held') {
    return { status: 'degraded', code: 'execution_store_lock_held' };
  }
  return { status: 'unavailable', code: 'execution_health_unavailable' };
}

function publicAuthority(status) {
  if (status?.state === 'uninitialized' && status.generation === 0) {
    return { status: 'uninitialized' };
  }
  if (!status || !['active', 'pending_rotation', 'revoked'].includes(status.state)
    || !Number.isSafeInteger(status.generation) || status.generation < 1
    || !Number.isSafeInteger(status.retiredKeyCount) || status.retiredKeyCount < 0
    || !Number.isSafeInteger(status.revokedKeyCount) || status.revokedKeyCount < 0) {
    throw new TypeError('authority trust status is malformed');
  }
  const activeKey = publicKey(status.active, 'authority active key');
  const pendingKey = publicKey(status.pending, 'authority pending key');
  const shapeIsConsistent = status.state === 'active'
    ? status.trusted === true && activeKey !== null && pendingKey === null
    : status.state === 'pending_rotation'
      ? status.trusted === false && activeKey !== null && pendingKey !== null
      : status.trusted === false && activeKey === null && pendingKey === null;
  if (!shapeIsConsistent) throw new TypeError('authority trust status is inconsistent');
  return {
    status: status.state,
    generation: status.generation,
    activeKey,
    pendingKey,
    retiredKeyCount: status.retiredKeyCount,
    revokedKeyCount: status.revokedKeyCount,
  };
}

function publicExecutor(status) {
  if (status === null) return { status: 'uninitialized' };
  if (!status || status.schemaVersion !== 1
    || !Number.isSafeInteger(status.generation) || status.generation < 1
    || !IDENTIFIER.test(status.executorId ?? '')) {
    throw new TypeError('executor identity status is malformed');
  }
  const activeKey = publicKey(status.active, 'executor active key');
  const pendingKey = publicKey(status.pending, 'executor pending key');
  return {
    status: pendingKey ? 'pending_rotation' : activeKey ? 'active' : 'revoked',
    generation: status.generation,
    executorId: status.executorId,
    activeKey,
    pendingKey,
  };
}

function publicLifecycle(replica) {
  if (replica === null) return { status: 'uninitialized' };
  const head = replica?.history?.at(-1);
  const profiles = head?.manifest?.profiles;
  if (!head || !Number.isSafeInteger(head.manifest.generation)
    || head.manifest.generation < 1 || !FINGERPRINT.test(head.digest ?? '')
    || !Array.isArray(profiles) || profiles.length > 256
    || profiles.some((profile) => !['active', 'retired'].includes(profile?.state))) {
    throw new TypeError('profile lifecycle status is malformed');
  }
  return {
    status: 'available',
    head: { generation: head.manifest.generation, digest: head.digest },
    activeProfileCount: profiles.filter(({ state }) => state === 'active').length,
    retiredProfileCount: profiles.filter(({ state }) => state === 'retired').length,
  };
}

const DEFAULT_READERS = {
  getAuthorityTrustStatus,
  getExecutorIdentityStatus,
  loadAuthorityAuditKeyring,
  readProfileLifecycle: ({ profileLifecyclePath, trustedIssuers }) => (
    new ProfileLifecycleReplica(profileLifecyclePath).read(trustedIssuers)
  ),
};

/**
 * Read a redacted snapshot for Cenno. Every dependency is read-only and each
 * subsystem is isolated so corrupt or unavailable state never leaks parser or
 * filesystem details and never prevents the remaining facts from loading.
 */
export async function getGuardianSecurityStatus({
  paths,
  executionHealth,
  readers = DEFAULT_READERS,
}) {
  if (!paths?.authorityTrustPath || !paths?.executorIdentityPath || !paths?.profileLifecyclePath) {
    throw new TypeError('complete Guardian security status paths are required');
  }

  const authorityPromise = readers.getAuthorityTrustStatus({
    trustPath: paths.authorityTrustPath,
  }).then(publicAuthority).catch(() => ({
    status: 'unavailable', code: 'authority_trust_unavailable',
  }));
  const executorPromise = readers.getExecutorIdentityStatus({
    identityPath: paths.executorIdentityPath,
  }).then(publicExecutor).catch(() => ({
    status: 'unavailable', code: 'executor_identity_unavailable',
  }));
  const lifecyclePromise = readers.loadAuthorityAuditKeyring({
    trustPath: paths.authorityTrustPath,
  }).then(({ trustedIssuers }) => readers.readProfileLifecycle({
    profileLifecyclePath: paths.profileLifecyclePath,
    trustedIssuers,
  })).then(publicLifecycle).catch(() => ({
    status: 'unavailable', code: 'profile_lifecycle_unavailable',
  }));

  const [personalContractsAuthority, executorIdentity, profileLifecycle] = await Promise.all([
    authorityPromise,
    executorPromise,
    lifecyclePromise,
  ]);
  return {
    schemaVersion: 1,
    reportedBy: 'disk-guardian',
    execution: executionStatus(executionHealth),
    personalContractsAuthority,
    executorIdentity,
    profileLifecycle,
  };
}
