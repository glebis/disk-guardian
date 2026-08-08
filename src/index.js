import { chmod, open, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { basename, dirname, join, resolve } from 'node:path';

export {
  collectDiskSample,
  evaluateDiskRisk,
  sampleFromStatfs,
  validateDiskSample,
  validateDiskRiskPolicy,
} from './monitor.js';
export {
  CAPABILITY_PROFILES,
  getCapabilityProfile,
  validateCapabilityParameters,
} from './capability-profiles.js';
export {
  abortAuthorityRotation,
  commitAuthorityRotation,
  getAuthorityTrustStatus,
  initializeAuthorityTrust,
  inspectAuthorityPublicKey,
  loadAuthorityAuditKeyring,
  loadAuthorityTrustRegistry,
  loadTrustedAuthority,
  migrateLegacyAuthorityTrust,
  revokeActiveAuthority,
  stageAuthorityRotation,
  validateAuthorityTrustRegistry,
} from './authority-trust.js';
export { AuthorizationReceiptStore } from './authorization-store.js';
export {
  PROFILE_LIFECYCLE_GENESIS_DIGEST,
  PROFILE_LIFECYCLE_PROTOCOL,
  ProfileLifecycleReplica,
  digestProfileLifecycle,
} from './profile-lifecycle.js';
export { AuthorizedRunStore, runAuthorizedScan } from './authorized-scans.js';
export {
  CLEANUP_PREVIEW_RETENTION_MS,
  CleanupPreviewError,
  CleanupPreviewStore,
  digestCleanupPreview,
  previewRefForDigest,
} from './cleanup-preview.js';
export {
  CleanupRejectedError,
  CleanupUnavailableError,
  loadTrashAddon,
  runAuthorizedCleanup,
} from './cleanup-executor.js';
export {
  RUN_EVENT_GENESIS_DIGEST,
  advanceRunEventDigest,
  canonicalJson as canonicalRunEventJson,
  digestRunEventPrefix,
} from './run-event-chain.js';
export {
  GuardianExecutionController,
  initializeGuardianExecutionController,
} from './execution-controller.js';
export {
  attestRunEventPage,
  commitExecutorIdentityRotation,
  ensureExecutorIdentity,
  getExecutorIdentityStatus,
  initializeExecutorIdentity,
  inspectExecutorPublicKey,
  revokeExecutorIdentity,
  stageExecutorIdentityRotation,
} from './executor-identity.js';
export { DiskSampleLog, formatStatus, runMonitoringCycle } from './operations.js';
export {
  MonitoringPolicyStore,
  applyMonitoringPolicy,
  monitoringPolicyFromRuntimeConfig,
  validateMonitoringPolicy,
} from './monitoring-policy.js';
export {
  createDefaultConfig,
  loadOrCreateConfig,
  resolveGuardianPaths,
  runGuardianDiagnostics,
  runGuardianOnce,
  runGuardianService,
  validateRuntimeConfig,
} from './runtime.js';
export { DiagnosticReportLog, SafeDiagnosticsScanner, formatDiagnosticReport } from './diagnostics.js';
export {
  GuardianStatusServer,
  ensureGuardianIpcCredentials,
  ensureIpcToken,
  probeGuardianSocket,
  requestGuardianStatus,
} from './ipc.js';
export { getGuardianSecurityStatus } from './security-status.js';
export {
  canonicalReceiptPayload,
  fingerprintPublicKey,
  importAuthorizationReceipt,
  verifyAuthorizationReceipt,
} from './receipts.js';

const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const IDENTIFIER = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const SAFE_OPERATIONS = new Set(['scan', 'cleanup']);
const SAFE_ROOTS = new Set([
  'user.caches',
  'user.downloads',
  'user.trash',
  'user.developer-builds',
]);
const SAFE_ADAPTERS = new Map([
  ['mole-safe-adapter', 'scan'],
  ['disk-cleanup-safe-adapter', 'cleanup'],
]);
const TERMINAL_STATUSES = new Set(['succeeded', 'failed', 'cancelled', 'expired']);
const STORE_QUEUES = new Map();

function clone(value) {
  return structuredClone(value);
}

export function emptyState() {
  return {
    schemaVersion: 1,
    sequence: 0,
    profiles: [],
    contracts: [],
    authorizations: [],
    decisions: [],
    events: [],
  };
}

function isIsoInstant(value) {
  return typeof value === 'string'
    && ISO_INSTANT.test(value)
    && !Number.isNaN(Date.parse(value))
    && new Date(value).toISOString() === value;
}

function requireClock(context) {
  if (!isIsoInstant(context?.now)) {
    throw new TypeError('context.now must be an explicit ISO clock value');
  }
  if (typeof context.actor !== 'string' || !IDENTIFIER.test(context.actor)) {
    throw new TypeError('context.actor must be a valid identifier');
  }
}

function hasRole(context, role) {
  return Array.isArray(context?.roles) && context.roles.includes(role);
}

function isJsonData(value) {
  if (value === null) return true;
  if (['string', 'boolean'].includes(typeof value)) return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(isJsonData);
  if (typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype) return false;
  return Object.values(value).every(isJsonData);
}

function validateProfile(profile) {
  if (!isJsonData(profile)) return 'profile must contain JSON data only';
  const keys = new Set(Object.keys(profile));
  const allowedKeys = new Set([
    'id', 'version', 'adapterId', 'operation', 'allowedRoots', 'timeoutSeconds',
    'cancellation', 'requiresPreview', 'maxEstimatedBytes', 'parameterSchema',
  ]);
  if ([...keys].some((key) => !allowedKeys.has(key))) return 'profile contains executable or unsupported fields';
  if (typeof profile.id !== 'string' || !IDENTIFIER.test(profile.id)) return 'profile id is required';
  if (!Number.isInteger(profile.version) || profile.version < 1) return 'profile version is invalid';
  if (!SAFE_ADAPTERS.has(profile.adapterId)) return 'adapter is not allowlisted';
  if (!SAFE_OPERATIONS.has(profile.operation)) return 'unsafe operation';
  if (SAFE_ADAPTERS.get(profile.adapterId) !== profile.operation) return 'adapter does not support the operation';
  if (!Array.isArray(profile.allowedRoots) || profile.allowedRoots.length === 0) return 'allowed roots are required';
  if (profile.allowedRoots.some((root) => !SAFE_ROOTS.has(root))) {
    return 'root is not allowlisted; arbitrary paths are not allowed';
  }
  if (!Number.isInteger(profile.timeoutSeconds) || profile.timeoutSeconds <= 0) return 'timeout must be positive';
  if (profile.cancellation !== 'cooperative') return 'cancellation must be cooperative';
  if (profile.operation === 'cleanup' && profile.requiresPreview !== true) return 'cleanup requires preview';
  if (profile.operation === 'cleanup'
    && (!Number.isSafeInteger(profile.maxEstimatedBytes) || profile.maxEstimatedBytes <= 0)) {
    return 'cleanup requires a positive maximum estimated byte limit';
  }
  if (profile.operation === 'scan' && profile.maxEstimatedBytes !== undefined) {
    return 'scan profiles cannot define a cleanup estimate limit';
  }
  if (!profile.parameterSchema || typeof profile.parameterSchema !== 'object' || Array.isArray(profile.parameterSchema)) {
    return 'parameter schema is invalid';
  }
  for (const [name, rule] of Object.entries(profile.parameterSchema)) {
    if (name.toLowerCase().includes('path')) return 'path parameters are not allowed';
    if (!isJsonData(rule) || rule.type !== 'integer') return 'only bounded integer parameters are allowed';
    if (!Number.isFinite(rule.minimum) || !Number.isFinite(rule.maximum) || rule.minimum > rule.maximum) {
      return 'parameter bounds are invalid';
    }
  }
  return null;
}

function validateState(state) {
  if (!state || Array.isArray(state) || typeof state !== 'object') {
    throw new TypeError('state must be an object');
  }
  if (state.schemaVersion !== 1 || !Number.isInteger(state.sequence) || state.sequence < 0) {
    throw new TypeError('unsupported or malformed state schema');
  }
  for (const field of ['profiles', 'contracts', 'authorizations', 'decisions', 'events']) {
    if (!Array.isArray(state[field])) throw new TypeError(`state.${field} must be an array`);
  }
  for (const profile of state.profiles) {
    const reason = validateProfile(profile);
    if (reason) throw new TypeError(`invalid stored profile: ${reason}`);
  }
  for (const contract of state.contracts) {
    if (!contract || !IDENTIFIER.test(contract.id) || contract.status !== 'active') {
      throw new TypeError('invalid stored contract');
    }
  }
  for (const authorization of state.authorizations) {
    if (
      !authorization
      || !IDENTIFIER.test(authorization.id)
      || !IDENTIFIER.test(authorization.contractId)
      || !IDENTIFIER.test(authorization.executorId)
      || !isIsoInstant(authorization.expiresAt)
      || !['issued', 'claimed', 'running', ...TERMINAL_STATUSES].includes(authorization.status)
      || !Number.isInteger(authorization.progress)
      || authorization.progress < 0
      || authorization.progress > 100
      || !isJsonData(authorization.parameters)
    ) {
      throw new TypeError('invalid stored authorization');
    }
    const profile = state.profiles.find(({ id, version }) => (
      id === authorization.profile?.id && version === authorization.profile?.version
    ));
    if (!profile || validateParameters(profile.parameterSchema, authorization.parameters)) {
      throw new TypeError('stored authorization does not match its profile');
    }
    if (profile.operation === 'cleanup'
      && (typeof authorization.previewRef !== 'string'
        || !Number.isSafeInteger(authorization.estimatedBytes)
        || authorization.estimatedBytes < 0
        || authorization.estimatedBytes > profile.maxEstimatedBytes)) {
      throw new TypeError('stored cleanup authorization exceeds its profile');
    }
  }
  return state;
}

function validateParameters(schema, parameters) {
  if (!isJsonData(parameters) || !parameters || Array.isArray(parameters)) return 'parameters must be JSON data';
  const expected = Object.keys(schema);
  if (Object.keys(parameters).length !== expected.length || expected.some((key) => !(key in parameters))) {
    return 'parameters do not match the profile';
  }
  for (const [name, rule] of Object.entries(schema)) {
    const value = parameters[name];
    if (rule.type === 'integer' && (!Number.isInteger(value) || value < rule.minimum || value > rule.maximum)) {
      return `parameter ${name} is invalid`;
    }
  }
  return null;
}

function findAuthorization(state, command) {
  return state.authorizations.find((authorization) => authorization.id === command.authorizationId);
}

function requireExecutor(authorization, context) {
  if (!hasRole(context, 'executor')) return 'executor role is required';
  if (context.actor !== authorization.executorId) return 'executor does not own this authorization';
  return null;
}

function applyCommand(state, command, context) {
  switch (command?.type) {
    case 'profile.publish': {
      if (!hasRole(context, 'policy-admin')) return 'policy-admin role is required';
      const invalid = validateProfile(command.profile);
      if (invalid) return invalid;
      if (state.profiles.some(({ id, version }) => id === command.profile.id && version === command.profile.version)) {
        return 'profile version already exists and is immutable';
      }
      state.profiles.push(clone(command.profile));
      return null;
    }
    case 'contract.activate': {
      if (!hasRole(context, 'contract-admin')) return 'contract-admin role is required';
      if (typeof command.contractId !== 'string' || !IDENTIFIER.test(command.contractId)) return 'contract id is required';
      if (state.contracts.some(({ id }) => id === command.contractId)) return 'contract is already active';
      state.contracts.push({ id: command.contractId, status: 'active' });
      return null;
    }
    case 'authorization.issue': {
      if (!hasRole(context, 'authorizer')) return 'authorizer role is required';
      if (typeof command.authorizationId !== 'string' || !IDENTIFIER.test(command.authorizationId)) {
        return 'authorization id is required';
      }
      if (state.authorizations.some(({ id }) => id === command.authorizationId)) return 'one-time authorization already exists';
      if (!state.contracts.some(({ id, status }) => id === command.contractId && status === 'active')) {
        return 'contract is not active';
      }
      const profile = state.profiles.find(({ id, version }) => (
        id === command.profile?.id && version === command.profile?.version
      ));
      if (!profile) return 'profile version is not published';
      const invalid = validateParameters(profile.parameterSchema, command.parameters);
      if (invalid) return invalid;
      if (!isIsoInstant(command.expiresAt) || command.expiresAt <= context.now) {
        return 'authorization expiry must be after the current clock';
      }
      if (profile.requiresPreview && (typeof command.previewRef !== 'string' || !command.previewRef)) {
        return 'cleanup authorization requires a preview';
      }
      if (profile.operation === 'cleanup'
        && (!Number.isSafeInteger(command.estimatedBytes)
          || command.estimatedBytes < 0
          || command.estimatedBytes > profile.maxEstimatedBytes)) {
        return 'cleanup estimate exceeds the profile limit';
      }
      if (typeof command.executorId !== 'string' || !IDENTIFIER.test(command.executorId)) return 'executor id is required';
      const authorization = {
        id: command.authorizationId,
        contractId: command.contractId,
        profile: clone(command.profile),
        parameters: clone(command.parameters),
        executorId: command.executorId,
        expiresAt: command.expiresAt,
        ...(command.previewRef === undefined ? {} : { previewRef: command.previewRef }),
        ...(command.estimatedBytes === undefined ? {} : { estimatedBytes: command.estimatedBytes }),
        status: 'issued',
        progress: 0,
      };
      state.authorizations.push(authorization);
      return null;
    }
    case 'authorization.claim': {
      const authorization = findAuthorization(state, command);
      if (!authorization) return 'authorization not found';
      const denied = requireExecutor(authorization, context);
      if (denied) return denied;
      if (authorization.status !== 'issued') return 'authorization cannot be claimed from its current state';
      if (context.now >= authorization.expiresAt) return 'authorization has expired';
      authorization.status = 'claimed';
      return null;
    }
    case 'authorization.start': {
      const authorization = findAuthorization(state, command);
      if (!authorization) return 'authorization not found';
      const denied = requireExecutor(authorization, context);
      if (denied) return denied;
      if (authorization.status !== 'claimed') return 'authorization cannot start from its current state';
      if (context.now >= authorization.expiresAt) return 'authorization has expired';
      authorization.status = 'running';
      return null;
    }
    case 'authorization.progress': {
      const authorization = findAuthorization(state, command);
      if (!authorization) return 'authorization not found';
      const denied = requireExecutor(authorization, context);
      if (denied) return denied;
      if (authorization.status !== 'running') return 'progress requires a running authorization';
      if (!Number.isFinite(command.progress) || !Number.isInteger(command.progress)
        || command.progress < authorization.progress || command.progress > 100) {
        return 'progress must be a finite integer, monotonic, and at most 100';
      }
      authorization.progress = command.progress;
      return null;
    }
    case 'authorization.succeed': {
      const authorization = findAuthorization(state, command);
      if (!authorization) return 'authorization not found';
      const denied = requireExecutor(authorization, context);
      if (denied) return denied;
      if (authorization.status !== 'running') return TERMINAL_STATUSES.has(authorization.status)
        ? 'authorization is terminal'
        : 'authorization is not running';
      if (!isJsonData(command.result)) return 'result must be JSON data';
      authorization.status = 'succeeded';
      authorization.result = clone(command.result);
      return null;
    }
    case 'authorization.cancel':
    case 'authorization.fail': {
      const authorization = findAuthorization(state, command);
      if (!authorization) return 'authorization not found';
      const denied = requireExecutor(authorization, context);
      if (denied) return denied;
      if (authorization.status !== 'running') return TERMINAL_STATUSES.has(authorization.status)
        ? 'authorization is terminal'
        : 'authorization is not running';
      if (typeof command.reason !== 'string' || command.reason.length === 0 || command.reason.length > 1024) {
        return 'reason must be a non-empty string of at most 1024 characters';
      }
      authorization.status = command.type.endsWith('cancel') ? 'cancelled' : 'failed';
      authorization.reason = command.reason;
      return null;
    }
    case 'authorization.expire': {
      const authorization = findAuthorization(state, command);
      if (!authorization) return 'authorization not found';
      const denied = requireExecutor(authorization, context);
      if (denied) return denied;
      if (!['issued', 'claimed'].includes(authorization.status)) return 'authorization cannot expire after start or while running';
      if (context.now < authorization.expiresAt) return 'authorization has not expired';
      authorization.status = 'expired';
      return null;
    }
    default:
      return `unknown or unsupported command: ${command?.type ?? '<missing>'}`;
  }
}

export function execute(inputState, command, context) {
  requireClock(context);
  validateState(inputState);
  const state = clone(inputState);
  const authorizationBefore = command?.authorizationId
    ? findAuthorization(state, command)
    : null;
  const previousStatus = authorizationBefore?.status;
  const reason = applyCommand(state, command, context);
  const outcome = reason === null ? 'allow' : 'deny';
  const sequence = state.sequence + 1;
  const decision = {
    id: `decision-${String(sequence).padStart(6, '0')}`,
    commandType: command?.type,
    outcome,
    actor: context.actor,
    at: context.now,
    ...(reason === null ? {} : { reason }),
  };
  const authorizationAfter = command?.authorizationId
    ? findAuthorization(state, command)
    : null;
  const event = {
    id: `event-${String(sequence).padStart(6, '0')}`,
    decisionId: decision.id,
    commandType: command?.type,
    outcome,
    actor: context.actor,
    at: context.now,
    ...(command?.authorizationId ? { authorizationId: command.authorizationId } : {}),
    ...(previousStatus ? { previousStatus } : {}),
    ...(authorizationAfter?.status ? { nextStatus: authorizationAfter.status } : {}),
  };
  state.sequence = sequence;
  state.decisions.push(decision);
  state.events.push(event);
  return {
    ok: reason === null,
    decision,
    event,
    state,
  };
}

async function acquireLock(path) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      return await open(path, 'wx', 0o600);
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      await delay(10);
    }
  }
  throw new Error(`state lock is already held: ${path}`);
}

function serialize(path, operation) {
  const previous = STORE_QUEUES.get(path) ?? Promise.resolve();
  const current = previous.catch(() => {}).then(operation);
  STORE_QUEUES.set(path, current);
  current.finally(() => {
    if (STORE_QUEUES.get(path) === current) STORE_QUEUES.delete(path);
  }).catch(() => {});
  return current;
}

export class JsonFileStore {
  #path;
  #queue = Promise.resolve();
  #temporarySequence = 0;

  constructor(path) {
    this.#path = resolve(path);
  }

  async load() {
    return validateState(JSON.parse(await readFile(this.#path, 'utf8')));
  }

  async #saveSnapshot(state) {
    validateState(state);
    const temporaryPath = join(
      dirname(this.#path),
      `.${basename(this.#path)}.${this.#temporarySequence++}.tmp`,
    );
    try {
      await writeFile(temporaryPath, `${JSON.stringify(state)}\n`, {
        encoding: 'utf8',
        flag: 'wx',
        mode: 0o600,
      });
      await rename(temporaryPath, this.#path);
      await chmod(this.#path, 0o600);
    } catch (error) {
      await unlink(temporaryPath).catch(() => {});
      throw error;
    }
  }

  #withWriteLock(operation) {
    return serialize(this.#path, async () => {
      const lockPath = `${this.#path}.lock`;
      const handle = await acquireLock(lockPath);
      try {
        return await operation();
      } finally {
        await handle.close();
        await unlink(lockPath).catch(() => {});
      }
    });
  }

  save(state) {
    return this.#withWriteLock(() => this.#saveSnapshot(state));
  }

  execute(command, context) {
    const operation = this.#queue.then(() => this.#withWriteLock(async () => {
        const state = await this.load();
        const result = execute(state, command, context);
        await this.#saveSnapshot(result.state);
        return result;
      }));
    this.#queue = operation.catch(() => {});
    return operation;
  }
}
