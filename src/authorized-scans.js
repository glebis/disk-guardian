import { constants } from 'node:fs';
import {
  chmod,
  lstat,
  mkdir,
  open,
  rename,
  unlink,
  writeFile,
} from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { getCapabilityProfile } from './capability-profiles.js';
import { runGuardianDiagnostics } from './runtime.js';
import {
  RUN_EVENT_GENESIS_DIGEST,
  advanceRunEventDigest,
} from './run-event-chain.js';

const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const QUEUES = new Map();

async function ensureStoreDirectory(path) {
  await mkdir(path, { recursive: true, mode: 0o700 });
  let metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new Error('authorized run store directory must be a real directory');
  }
  await chmod(path, 0o700);
  metadata = await lstat(path);
  if (
    (metadata.mode & 0o777) !== 0o700
    || (typeof process.getuid === 'function' && metadata.uid !== process.getuid())
  ) {
    throw new Error('authorized run store directory must be owner-only mode 0700');
  }
}

function requireInstant(value, field) {
  if (
    typeof value !== 'string'
    || !ISO_INSTANT.test(value)
    || Number.isNaN(Date.parse(value))
    || new Date(value).toISOString() !== value
  ) {
    throw new TypeError(`${field} must be a canonical ISO instant`);
  }
}

function isCanonicalInstant(value) {
  try {
    requireInstant(value, 'instant');
    return true;
  } catch {
    return false;
  }
}

function serialize(path, operation) {
  const prior = QUEUES.get(path) ?? Promise.resolve();
  const current = prior.catch(() => {}).then(operation);
  QUEUES.set(path, current);
  current.finally(() => {
    if (QUEUES.get(path) === current) QUEUES.delete(path);
  }).catch(() => {});
  return current;
}

async function acquireLock(path) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    try {
      return await open(path, 'wx', 0o600);
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      await delay(10);
    }
  }
  const error = new Error('authorized run store lock is already held');
  error.code = 'EXECUTION_STORE_LOCK_HELD';
  throw error;
}

async function atomicWrite(path, state) {
  await ensureStoreDirectory(dirname(path));
  const temporary = join(dirname(path), `.${basename(path)}.${crypto.randomUUID()}.tmp`);
  try {
    await writeFile(temporary, `${JSON.stringify(state)}\n`, {
      encoding: 'utf8',
      flag: 'wx',
      mode: 0o600,
    });
    await rename(temporary, path);
    await chmod(path, 0o600);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

function emptyRunState() {
  return { schemaVersion: 1, sequence: 0, runs: {}, events: [] };
}

const CLEANUP_STOP_REASONS = new Set([
  'completed', 'max_entries', 'max_bytes', 'max_duration', 'expired',
  'cancelled', 'profile_retired', 'authority_revoked', 'trash_failures',
]);
const CLEANUP_SKIP_REASONS = new Set(['skipped-changed', 'skipped-unreadable', 'skipped-bound']);
const DECIMAL_BYTES = /^(0|[1-9]\d{0,19})$/;

function isDecimalBytes(value) {
  return typeof value === 'string' && DECIMAL_BYTES.test(value);
}

function isCount(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

/**
 * Destructive-readiness spec §10.3. The terminal report of a cleanup run: per
 * outcome counts, the bytes actually moved separated from the folder estimates,
 * the stop reason, and the identity of what authorized it.
 */
export function isCleanupTerminalResult(result) {
  if (!result || Array.isArray(result) || typeof result !== 'object') return false;
  const expected = [
    'kind', 'previewRef', 'previewDigest', 'profileId', 'profileVersion', 'expiresAt',
    'counts', 'bytesMoved', 'bytesMovedExact', 'bytesMovedEstimated', 'stopReason',
    'folderBytesAreEstimates',
  ];
  const keys = Object.keys(result);
  if (keys.length !== expected.length || expected.some((key) => !keys.includes(key))) return false;
  const counts = result.counts;
  const countKeys = ['trashed', 'skippedChanged', 'skippedUnreadable', 'skippedBound', 'failed'];
  return result.kind === 'cleanup'
    && IDENTIFIER.test(result.previewRef ?? '')
    && /^sha256:[0-9a-f]{64}$/.test(result.previewDigest ?? '')
    && IDENTIFIER.test(result.profileId ?? '')
    && Number.isSafeInteger(result.profileVersion) && result.profileVersion >= 1
    && isCanonicalInstant(result.expiresAt)
    && Boolean(counts) && !Array.isArray(counts) && typeof counts === 'object'
    && Object.keys(counts).length === countKeys.length
    && countKeys.every((key) => isCount(counts[key]))
    && isDecimalBytes(result.bytesMoved)
    && isDecimalBytes(result.bytesMovedExact)
    && isDecimalBytes(result.bytesMovedEstimated)
    && BigInt(result.bytesMoved)
      === BigInt(result.bytesMovedExact) + BigInt(result.bytesMovedEstimated)
    && CLEANUP_STOP_REASONS.has(result.stopReason)
    && result.folderBytesAreEstimates === true;
}

function validateTerminalResult(result, type) {
  if (!result || Array.isArray(result) || typeof result !== 'object') return false;
  const keys = Object.keys(result);
  if (type === 'authorization.expired') {
    return keys.length === 1 && result.code === 'authorization_expired';
  }
  if (type === 'authorization.succeeded') {
    if (result.kind === 'cleanup') return isCleanupTerminalResult(result);
    return keys.length === 4
      && keys.every((key) => ['reportRef', 'observedBytes', 'files', 'partial'].includes(key))
      && IDENTIFIER.test(result.reportRef ?? '')
      && typeof result.observedBytes === 'string'
      && /^(0|[1-9]\d{0,19})$/.test(result.observedBytes)
      && BigInt(result.observedBytes) <= 18_446_744_073_709_551_615n
      && Number.isSafeInteger(result.files)
      && result.files >= 0
      && typeof result.partial === 'boolean';
  }
  return keys.length >= 1
    && keys.length <= 2
    && keys.every((key) => ['code', 'message'].includes(key))
    && ['process_restarted', 'cancelled', 'scan_failed', 'cleanup_failed'].includes(result.code)
    && (result.message === undefined
      || (typeof result.message === 'string' && result.message.length > 0 && result.message.length <= 400));
}

const AUTHORIZATION_EVENT_TYPES = new Set([
  'authorization.claimed', 'authorization.started', 'authorization.progress',
  'authorization.succeeded', 'authorization.failed', 'authorization.cancelled',
  'authorization.expired',
]);

/**
 * Destructive-readiness spec §10.2. Cleanup events share the one signed chain
 * with scan lifecycle events. `cleanup.preview.compiled` is the only event that
 * carries no authorization: a manifest is compiled before anything authorizes
 * it, and its digest must be in the chain from that moment (§11.4).
 */
const CLEANUP_EVENT_FIELDS = {
  'cleanup.preview.compiled': [
    'id', 'type', 'occurredAt', 'previewRef', 'previewDigest', 'entryCount', 'estimatedBytes',
  ],
  'cleanup.entry.trashed': [
    'id', 'type', 'authorizationId', 'occurredAt', 'index', 'scopeId', 'relativePath',
    'bytes', 'trashedPath',
  ],
  'cleanup.entry.skipped': [
    'id', 'type', 'authorizationId', 'occurredAt', 'index', 'scopeId', 'relativePath',
    'reason', 'property',
  ],
  'cleanup.entry.failed': [
    'id', 'type', 'authorizationId', 'occurredAt', 'index', 'scopeId', 'relativePath', 'errorCode',
  ],
  'cleanup.stopped': ['id', 'type', 'authorizationId', 'occurredAt', 'result'],
};
const REDACTED_RELATIVE_PATH = /^[^\0/][^\0]{0,255}$/;

function validateCleanupEvent(event) {
  const requiredPresent = (fields) => fields.every((field) => Object.hasOwn(event, field));
  if (event.type === 'cleanup.preview.compiled') {
    return requiredPresent(CLEANUP_EVENT_FIELDS[event.type])
      && IDENTIFIER.test(event.previewRef ?? '')
      && /^sha256:[0-9a-f]{64}$/.test(event.previewDigest ?? '')
      && isCount(event.entryCount) && event.entryCount >= 1
      && isDecimalBytes(event.estimatedBytes);
  }
  const entryShaped = isCount(event.index)
    && IDENTIFIER.test(event.scopeId ?? '')
    && typeof event.relativePath === 'string'
    && REDACTED_RELATIVE_PATH.test(event.relativePath);
  if (event.type === 'cleanup.entry.trashed') {
    return requiredPresent(CLEANUP_EVENT_FIELDS[event.type]) && entryShaped
      && isDecimalBytes(event.bytes)
      && typeof event.trashedPath === 'string'
      && event.trashedPath.length > 0 && event.trashedPath.length <= 1024;
  }
  if (event.type === 'cleanup.entry.skipped') {
    return requiredPresent(['id', 'type', 'authorizationId', 'occurredAt', 'index', 'scopeId', 'relativePath', 'reason'])
      && entryShaped
      && CLEANUP_SKIP_REASONS.has(event.reason)
      && (event.property === undefined
        || (typeof event.property === 'string' && event.property.length > 0 && event.property.length <= 64));
  }
  if (event.type === 'cleanup.entry.failed') {
    return requiredPresent(CLEANUP_EVENT_FIELDS[event.type]) && entryShaped
      && typeof event.errorCode === 'string'
      && /^[A-Za-z0-9_.:-]{1,64}$/.test(event.errorCode);
  }
  return requiredPresent(CLEANUP_EVENT_FIELDS[event.type])
    && isCleanupTerminalResult(event.result);
}

export function validateRunState(state) {
  if (
    !state
    || Array.isArray(state)
    || typeof state !== 'object'
    || state.schemaVersion !== 1
    || !Number.isSafeInteger(state.sequence)
    || state.sequence < 0
    || !state.runs
    || Array.isArray(state.runs)
    || typeof state.runs !== 'object'
    || !Array.isArray(state.events)
    || Object.keys(state).some((key) => !['schemaVersion', 'sequence', 'runs', 'events'].includes(key))
  ) {
    throw new TypeError('authorized run store is malformed');
  }
  const runFields = new Set([
    'authorizationId', 'receiptSignature', 'profileId', 'profileVersion',
    'expiresAt', 'status', 'progress', 'claimedAt', 'startedAt', 'finishedAt',
    'result',
  ]);
  for (const [id, run] of Object.entries(state.runs)) {
    if (
      !IDENTIFIER.test(id)
      || run?.authorizationId !== id
      || Object.keys(run).some((key) => !runFields.has(key))
      || typeof run.receiptSignature !== 'string'
      || run.receiptSignature.length === 0
      || !IDENTIFIER.test(run.profileId ?? '')
      || !Number.isSafeInteger(run.profileVersion)
      || run.profileVersion < 1
      || !isCanonicalInstant(run.expiresAt)
      || (run.claimedAt !== undefined && !isCanonicalInstant(run.claimedAt))
      || (run.status !== 'expired' && !isCanonicalInstant(run.claimedAt))
      || !['claimed', 'running', 'succeeded', 'failed', 'cancelled', 'expired'].includes(run.status)
      || !Number.isSafeInteger(run.progress)
      || run.progress < 0
      || run.progress > 100
      || (run.startedAt !== undefined && !isCanonicalInstant(run.startedAt))
      || (run.finishedAt !== undefined && !isCanonicalInstant(run.finishedAt))
      || (['claimed', 'running'].includes(run.status) && run.result !== undefined)
      || (['succeeded', 'failed', 'cancelled', 'expired'].includes(run.status)
        && !validateTerminalResult(run.result, `authorization.${run.status}`))
    ) {
      throw new TypeError('authorized run store contains an invalid run');
    }
  }
  if (state.sequence !== state.events.length) {
    throw new TypeError('authorized run store event sequence is malformed');
  }
  const latestProgress = new Map();
  const eventLifecycle = new Map();
  let priorOccurredAt = null;
  for (const [index, event] of state.events.entries()) {
    const expectedId = `run-event-${String(index + 1).padStart(6, '0')}`;
    const baseFields = ['id', 'type', 'authorizationId', 'occurredAt'];
    const allowedFields = new Set(event?.type === 'authorization.progress'
      ? [...baseFields, 'progress']
      : CLEANUP_EVENT_FIELDS[event?.type]
        ? CLEANUP_EVENT_FIELDS[event.type]
        : AUTHORIZATION_EVENT_TYPES.has(event?.type)
          && !['authorization.claimed', 'authorization.started'].includes(event.type)
          ? [...baseFields, 'result']
          : baseFields);
    const isCleanupEvent = Boolean(CLEANUP_EVENT_FIELDS[event?.type]);
    const isPreviewEvent = event?.type === 'cleanup.preview.compiled';
    if (
      !event || Array.isArray(event) || typeof event !== 'object'
      || event.id !== expectedId
      || !(AUTHORIZATION_EVENT_TYPES.has(event.type) || isCleanupEvent)
      || (!isPreviewEvent && !state.runs[event.authorizationId])
      || Object.keys(event).some((key) => !allowedFields.has(key))
      || !isCanonicalInstant(event.occurredAt)
      || (event.type === 'authorization.progress'
        && (!Number.isSafeInteger(event.progress) || event.progress < 0 || event.progress > 100))
      || (event.type === 'authorization.expired'
        && event.occurredAt < state.runs[event.authorizationId].expiresAt)
      || (isCleanupEvent && !validateCleanupEvent(event))
      || (!isCleanupEvent && allowedFields.has('result')
        && !validateTerminalResult(event.result, event.type))
    ) {
      throw new TypeError('authorized run store contains an invalid event');
    }
    if (priorOccurredAt !== null && event.occurredAt < priorOccurredAt) {
      throw new TypeError('authorized run store events are not chronologically ordered');
    }
    priorOccurredAt = event.occurredAt;
    if (isPreviewEvent) continue;
    const lifecycle = eventLifecycle.get(event.authorizationId);
    if (isCleanupEvent) {
      if (lifecycle?.status !== 'running') {
        throw new TypeError('authorized run store cleanup event is out of order');
      }
      continue;
    }
    if (event.type === 'authorization.claimed') {
      if (lifecycle) {
        throw new TypeError('authorized run store events contain a duplicate claim');
      }
      eventLifecycle.set(event.authorizationId, {
        status: 'claimed',
        progress: 0,
        claimedAt: event.occurredAt,
      });
    } else if (event.type === 'authorization.started') {
      if (lifecycle?.status !== 'claimed') {
        throw new TypeError('authorized run store start event is out of order');
      }
      lifecycle.status = 'running';
      lifecycle.startedAt = event.occurredAt;
    } else if (event.type === 'authorization.progress') {
      if (lifecycle?.status !== 'running') {
        throw new TypeError('authorized run store progress event is out of order');
      }
      const prior = latestProgress.get(event.authorizationId) ?? 0;
      if (event.progress <= prior) {
        throw new TypeError('authorized run store progress events are not monotonic');
      }
      latestProgress.set(event.authorizationId, event.progress);
      lifecycle.progress = event.progress;
    } else if (event.type === 'authorization.expired') {
      if (lifecycle && lifecycle.status !== 'claimed') {
        throw new TypeError('authorized run store expiry event is out of order');
      }
      const expired = lifecycle ?? { progress: 0 };
      expired.status = 'expired';
      expired.finishedAt = event.occurredAt;
      expired.result = structuredClone(event.result);
      eventLifecycle.set(event.authorizationId, expired);
    } else {
      const canFailClaimed = event.type === 'authorization.failed' && lifecycle?.status === 'claimed';
      if (lifecycle?.status !== 'running' && !canFailClaimed) {
        throw new TypeError('authorized run store terminal event is out of order');
      }
      lifecycle.status = event.type.slice('authorization.'.length);
      lifecycle.progress = event.type === 'authorization.succeeded' ? 100 : lifecycle.progress;
      lifecycle.finishedAt = event.occurredAt;
      lifecycle.result = structuredClone(event.result);
    }
  }
  for (const run of Object.values(state.runs)) {
    const lifecycle = eventLifecycle.get(run.authorizationId);
    const recordedProgress = latestProgress.get(run.authorizationId) ?? 0;
    if (
      !lifecycle
      || lifecycle.status !== run.status
      || lifecycle.progress !== run.progress
      || lifecycle.claimedAt !== run.claimedAt
      || lifecycle.startedAt !== run.startedAt
      || lifecycle.finishedAt !== run.finishedAt
      || JSON.stringify(lifecycle.result) !== JSON.stringify(run.result)
      || (run.status === 'succeeded' && run.progress !== 100)
      || (run.status !== 'succeeded' && run.progress !== recordedProgress)
    ) {
      throw new TypeError('authorized run store progress does not match its events');
    }
  }
  return structuredClone(state);
}

function appendEvent(state, run, type, occurredAt, details = {}) {
  state.sequence += 1;
  state.events.push({
    id: `run-event-${String(state.sequence).padStart(6, '0')}`,
    type,
    authorizationId: run.authorizationId,
    occurredAt,
    ...details,
  });
}

export class AuthorizedRunStore {
  #path;

  constructor(path) {
    if (typeof path !== 'string' || path.length === 0) {
      throw new TypeError('authorized run store path is required');
    }
    this.#path = resolve(path);
  }

  async #read() {
    let handle;
    try {
      handle = await open(this.#path, constants.O_RDONLY | constants.O_NOFOLLOW);
    } catch (error) {
      if (error?.code === 'ENOENT') return emptyRunState();
      throw error;
    }
    try {
      const metadata = await handle.stat();
      if (
        !metadata.isFile()
        || (metadata.mode & 0o777) !== 0o600
        || (typeof process.getuid === 'function' && metadata.uid !== process.getuid())
      ) {
        throw new Error('authorized run store must be an owner-only regular 0600 file');
      }
      const raw = await handle.readFile('utf8');
      if (!raw.endsWith('\n')) throw new Error('authorized run store is truncated');
      return validateRunState(JSON.parse(raw));
    } finally {
      await handle.close();
    }
  }

  read() {
    return serialize(this.#path, () => this.#read());
  }

  async readEventPage({ afterSequence, afterDigest, limit }) {
    if (!Number.isSafeInteger(afterSequence) || afterSequence < 0) {
      throw new TypeError('afterSequence must be a non-negative safe integer');
    }
    if (!/^sha256:[0-9a-f]{64}$/.test(afterDigest ?? '')) {
      throw new TypeError('afterDigest must be a sha256 digest');
    }
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      throw new TypeError('limit must be an integer from 1 through 100');
    }
    const state = await this.read();
    if (afterSequence > state.sequence) {
      throw new Error('run event cursor is ahead of the Guardian journal');
    }
    let cursorDigest = RUN_EVENT_GENESIS_DIGEST;
    for (let index = 0; index < afterSequence; index += 1) {
      cursorDigest = advanceRunEventDigest(cursorDigest, state.events[index]);
    }
    if (cursorDigest !== afterDigest) {
      throw new Error('run event cursor digest does not match the Guardian journal');
    }
    const events = state.events.slice(afterSequence, afterSequence + limit);
    let throughDigest = cursorDigest;
    for (const event of events) throughDigest = advanceRunEventDigest(throughDigest, event);
    const throughSequence = afterSequence + events.length;
    return {
      schemaVersion: 1,
      fromSequence: afterSequence + 1,
      throughSequence,
      headSequence: state.sequence,
      fromDigest: cursorDigest,
      throughDigest,
      events,
      hasMore: throughSequence < state.sequence,
    };
  }

  #mutate(operation) {
    return serialize(this.#path, async () => {
      await ensureStoreDirectory(dirname(this.#path));
      const lockPath = `${this.#path}.lock`;
      const lock = await acquireLock(lockPath);
      try {
        const state = await this.#read();
        const result = operation(state);
        await atomicWrite(this.#path, state);
        return structuredClone(result);
      } finally {
        await lock.close();
        await unlink(lockPath).catch(() => {});
      }
    });
  }

  claim(receipt, now) {
    requireInstant(now, 'claim now');
    const authorization = receipt?.authorization;
    if (!authorization || !IDENTIFIER.test(authorization.id)) {
      throw new TypeError('a verified authorization receipt is required');
    }
    return this.#mutate((state) => {
      if (state.runs[authorization.id]) {
        throw new Error('authorization receipt was already claimed');
      }
      if (now >= authorization.expiresAt) {
        throw new Error('authorization receipt expired before claim');
      }
      const run = {
        authorizationId: authorization.id,
        receiptSignature: receipt.signature,
        profileId: authorization.profile.id,
        profileVersion: authorization.profile.version,
        expiresAt: authorization.expiresAt,
        status: 'claimed',
        progress: 0,
        claimedAt: now,
      };
      state.runs[authorization.id] = run;
      appendEvent(state, run, 'authorization.claimed', now);
      return run;
    });
  }

  expire(receipt, now) {
    requireInstant(now, 'expiry now');
    const authorization = receipt?.authorization;
    if (!authorization || !IDENTIFIER.test(authorization.id)
      || !IDENTIFIER.test(authorization.profile?.id ?? '')
      || !Number.isSafeInteger(authorization.profile?.version)
      || !isCanonicalInstant(authorization.expiresAt)
      || typeof receipt.signature !== 'string' || receipt.signature.length === 0) {
      throw new TypeError('a verified authorization receipt is required');
    }
    if (now < authorization.expiresAt) {
      throw new Error('authorization receipt is not expired');
    }
    return this.#mutate((state) => {
      let run = state.runs[authorization.id];
      if (run && (run.receiptSignature !== receipt.signature
        || run.profileId !== authorization.profile.id
        || run.profileVersion !== authorization.profile.version
        || run.expiresAt !== authorization.expiresAt)) {
        throw new Error('authorization receipt diverges from the durable run');
      }
      if (run?.status === 'expired') {
        return run;
      }
      if (run && run.status !== 'claimed') {
        throw new Error('authorization run cannot expire from its current state');
      }
      if (!run) {
        run = {
          authorizationId: authorization.id,
          receiptSignature: receipt.signature,
          profileId: authorization.profile.id,
          profileVersion: authorization.profile.version,
          expiresAt: authorization.expiresAt,
          status: 'expired',
          progress: 0,
          finishedAt: now,
          result: { code: 'authorization_expired' },
        };
        state.runs[authorization.id] = run;
      } else {
        run.status = 'expired';
        run.finishedAt = now;
        run.result = { code: 'authorization_expired' };
      }
      appendEvent(state, run, 'authorization.expired', now, {
        result: { code: 'authorization_expired' },
      });
      return run;
    });
  }

  async start(authorizationId, now) {
    requireInstant(now, 'start now');
    const transition = await this.#mutate((state) => {
      const run = state.runs[authorizationId];
      if (run?.status === 'expired') return { expired: true, run };
      if (!run || run.status !== 'claimed') {
        throw new Error('authorization run cannot start from its current state');
      }
      if (now >= run.expiresAt) {
        run.status = 'expired';
        run.finishedAt = now;
        run.result = { code: 'authorization_expired' };
        appendEvent(state, run, 'authorization.expired', now, {
          result: { code: 'authorization_expired' },
        });
        return { expired: true, run };
      }
      run.status = 'running';
      run.startedAt = now;
      appendEvent(state, run, 'authorization.started', now);
      return { expired: false, run };
    });
    if (transition.expired) throw new Error('authorization expired before start');
    return transition.run;
  }

  recordProgress(authorizationId, progress, now) {
    requireInstant(now, 'progress now');
    if (!Number.isSafeInteger(progress) || progress < 0 || progress > 100) {
      throw new TypeError('progress must be an integer from 0 through 100');
    }
    return this.#mutate((state) => {
      const run = state.runs[authorizationId];
      if (!run || run.status !== 'running') {
        throw new Error('authorization progress requires a running run');
      }
      if (progress < run.progress) {
        throw new Error('authorization progress must be monotonic');
      }
      if (progress === run.progress) return run;
      run.progress = progress;
      appendEvent(state, run, 'authorization.progress', now, { progress });
      return run;
    });
  }

  /** §10.2: the manifest digest enters the chain the moment it is compiled. */
  recordPreviewCompiled({ previewRef, previewDigest, entryCount, estimatedBytes }, now) {
    requireInstant(now, 'preview now');
    return this.#mutate((state) => {
      const event = {
        id: '',
        type: 'cleanup.preview.compiled',
        occurredAt: now,
        previewRef,
        previewDigest,
        entryCount,
        estimatedBytes,
      };
      state.sequence += 1;
      event.id = `run-event-${String(state.sequence).padStart(6, '0')}`;
      state.events.push(event);
      if (!validateCleanupEvent(event)) {
        throw new TypeError('cleanup preview event is invalid');
      }
      return { sequence: state.sequence };
    });
  }

  /** §7.5: one event per entry outcome, appended while the run is running. */
  recordCleanupEntry(authorizationId, outcome, now) {
    requireInstant(now, 'cleanup entry now');
    const types = {
      trashed: 'cleanup.entry.trashed',
      skipped: 'cleanup.entry.skipped',
      failed: 'cleanup.entry.failed',
    };
    const type = types[outcome?.outcome];
    if (!type) throw new TypeError('cleanup entry outcome is invalid');
    return this.#mutate((state) => {
      const run = state.runs[authorizationId];
      if (!run || run.status !== 'running') {
        throw new Error('cleanup entry outcome requires a running run');
      }
      const { outcome: ignored, ...details } = outcome;
      appendEvent(state, run, type, now, details);
      const event = state.events.at(-1);
      if (!validateCleanupEvent(event)) throw new TypeError('cleanup entry event is invalid');
      return { sequence: state.sequence };
    });
  }

  /** §8.1: the bounded stop, recorded before the terminal lifecycle event. */
  recordCleanupStopped(authorizationId, result, now) {
    requireInstant(now, 'cleanup stop now');
    if (!isCleanupTerminalResult(result)) throw new TypeError('cleanup stop result is invalid');
    return this.#mutate((state) => {
      const run = state.runs[authorizationId];
      if (!run || run.status !== 'running') {
        throw new Error('cleanup stop requires a running run');
      }
      appendEvent(state, run, 'cleanup.stopped', now, { result: structuredClone(result) });
      return { sequence: state.sequence };
    });
  }

  finish(authorizationId, outcome, now, details) {
    requireInstant(now, 'finish now');
    if (!['succeeded', 'failed', 'cancelled'].includes(outcome)) {
      throw new TypeError('run outcome is invalid');
    }
    if (!validateTerminalResult(details, `authorization.${outcome}`)) {
      throw new TypeError('run outcome result is invalid');
    }
    return this.#mutate((state) => {
      const run = state.runs[authorizationId];
      if (!run || run.status !== 'running') {
        throw new Error('authorization run cannot finish from its current state');
      }
      run.status = outcome;
      run.progress = outcome === 'succeeded' ? 100 : run.progress;
      run.finishedAt = now;
      run.result = structuredClone(details);
      appendEvent(state, run, `authorization.${outcome}`, now, {
        result: structuredClone(details),
      });
      return run;
    });
  }

  recoverInterrupted(now) {
    requireInstant(now, 'recovery now');
    return this.#mutate((state) => {
      const recovered = [];
      for (const run of Object.values(state.runs)) {
        if (!['claimed', 'running'].includes(run.status)) continue;
        if (run.status === 'claimed' && now >= run.expiresAt) {
          run.status = 'expired';
          run.finishedAt = now;
          run.result = { code: 'authorization_expired' };
          appendEvent(state, run, 'authorization.expired', now, {
            result: { code: 'authorization_expired' },
          });
          recovered.push(run.authorizationId);
          continue;
        }
        run.status = 'failed';
        run.finishedAt = now;
        run.result = { code: 'process_restarted' };
        appendEvent(state, run, 'authorization.failed', now, {
          result: { code: 'process_restarted' },
        });
        recovered.push(run.authorizationId);
      }
      return recovered;
    });
  }
}

export async function runAuthorizedScan({
  authorizationId,
  receiptStore,
  runStore,
  paths,
  homeDirectory,
  now,
  clock = () => now ?? new Date().toISOString(),
  scanner,
  signal,
  onStarted,
}) {
  if (!IDENTIFIER.test(authorizationId ?? '')) {
    throw new TypeError('authorizationId is invalid');
  }
  if (typeof clock !== 'function') throw new TypeError('clock must be a function');
  const snapshot = await receiptStore.read();
  const receipt = snapshot.receipts.find(
    (candidate) => candidate.authorization.id === authorizationId,
  );
  if (!receipt) throw new Error('imported authorization receipt was not found');
  const profile = getCapabilityProfile(
    receipt.authorization.profile.id,
    receipt.authorization.profile.version,
  );
  if (!profile || profile.operation !== 'scan' || profile.adapterId !== 'guardian-safe-diagnostics') {
    throw new Error('only the compiled read-only scan capability is executable');
  }
  const claimedAt = now ?? clock();
  if (claimedAt >= receipt.authorization.expiresAt) {
    await runStore.expire(receipt, claimedAt);
    throw new Error('authorization expired before claim or start');
  }
  await runStore.claim(receipt, claimedAt);
  const startedAt = clock();
  const startedRun = await runStore.start(authorizationId, startedAt);
  onStarted?.(startedRun);
  try {
    const status = await runGuardianDiagnostics({
      paths,
      homeDirectory,
      now: startedAt,
      scopes: profile.allowedRoots,
      limits: receipt.authorization.parameters,
      ...(scanner ? { scanner } : {}),
      signal,
      onProgress: ({ progress }) => runStore.recordProgress(
        authorizationId,
        progress,
        clock(),
      ),
    });
    await runStore.finish(authorizationId, 'succeeded', clock(), {
      reportRef: status.preview.previewRef,
      observedBytes: status.report.totals.bytes,
      files: status.report.totals.files,
      partial: status.report.partial,
    });
    return status;
  } catch (error) {
    const cancelled = error?.name === 'AbortError';
    await runStore.finish(
      authorizationId,
      cancelled ? 'cancelled' : 'failed',
      clock(),
      {
        code: cancelled ? 'cancelled' : 'scan_failed',
        message: (error instanceof Error ? error.message : String(error)).slice(0, 400) || 'scan failed',
      },
    );
    throw error;
  }
}
